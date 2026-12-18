import logging
import os
import secrets
import smtplib
import sqlite3
import ssl
import time
import uuid
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from pydantic import BaseModel, Field

from .auth import HASHER, ROLES, digest
from .db import connect, transaction


class Address(BaseModel):
    email: str = Field(
        min_length=5, max_length=254, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$"
    )


class Invitation(Address):
    role: str


class Redemption(BaseModel):
    token: str = Field(min_length=43, max_length=128, pattern=r"^[a-zA-Z0-9_-]+$")
    password: str = Field(min_length=14, max_length=256)


def mail_settings():
    site = os.environ.get("SOC_PUBLIC_ORIGIN", "")
    parsed = urlsplit(site)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise HTTPException(503, "Account mail requires a configured HTTPS console.")
    host = os.environ.get("SOC_SMTP_HOST")
    sender = os.environ.get("SOC_MAIL_FROM")
    if not host or not sender:
        raise HTTPException(503, "Account mail is unavailable.")
    return site.rstrip("/"), host, sender


def deliver(path, settings, email, token, purpose):
    site, host, sender = settings
    try:
        message = EmailMessage()
        message["From"] = sender
        message["To"] = email
        message["Subject"] = (
            "Autonomous SOC Workbench account invitation"
            if purpose == "invite"
            else "Reset your Autonomous SOC Workbench password"
        )
        message.set_content(
            "Open this one-use link within 20 minutes.\n\n"
            + site
            + "/#account-link/"
            + token
        )
        with smtplib.SMTP_SSL(
            host,
            int(os.environ.get("SOC_SMTP_PORT", "465")),
            timeout=10,
            context=ssl.create_default_context(),
        ) as smtp:
            if os.environ.get("SOC_SMTP_USER"):
                password = (
                    Path(os.environ["SOC_SMTP_PASSWORD_FILE"]).read_text().strip()
                )
                smtp.login(os.environ["SOC_SMTP_USER"], password)
            if smtp.send_message(message):
                raise RuntimeError("Recipient rejected.")
    except Exception:
        with connect(path) as db:
            db.execute("DELETE FROM account_links WHERE digest=?", (digest(token),))
        logging.getLogger("uvicorn.error").error("Account link delivery failed")


def issue(db, tenant, email, role, purpose, now):
    value = secrets.token_urlsafe(48)
    db.execute(
        "DELETE FROM account_links WHERE expires_at<=? OR (tenant_id=? AND email=? AND purpose=?)",
        (now, tenant, email, purpose),
    )
    db.execute(
        "INSERT INTO account_links VALUES (?,?,?,?,?,?)",
        (digest(value), tenant, email, role, purpose, now + 1200),
    )
    return value


def create_router(path, user, check_csrf):
    api = APIRouter()

    @api.post("/api/users/invite", status_code=202)
    def invite(body: Invitation, request: Request, tasks: BackgroundTasks):
        email = body.email.lower()
        with connect(path) as db, transaction(db):
            row = user(db, request)
            check_csrf(request)
            if (
                row["role"] not in ("super_admin", "tenant_admin")
                or body.role not in ROLES
                or body.role == "super_admin"
            ):
                raise HTTPException(403, "Invitation outside your permissions.")
            settings = mail_settings()
            if db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                raise HTTPException(409, "Unable to issue this invitation.")
            try:
                token = issue(
                    db, row["tenant_id"], email, body.role, "invite", int(time.time())
                )
            except sqlite3.IntegrityError:
                raise HTTPException(409, "Unable to issue this invitation.")
            db.execute(
                "INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                (row["tenant_id"], row["id"], "invite_requested", int(time.time())),
            )
        tasks.add_task(deliver, path, settings, email, token, "invite")
        return {"status": "accepted"}

    @api.post("/api/password/forgot", status_code=202)
    def forgot(body: Address, request: Request, tasks: BackgroundTasks):
        settings = mail_settings()
        email = body.email.lower()
        now = int(time.time())
        key = digest("reset:" + (request.client.host if request.client else "local"))
        with connect(path) as db, transaction(db):
            db.execute("DELETE FROM login_budget WHERE since<=?", (now - 900,))
            db.execute(
                "INSERT INTO login_budget VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1",
                (key, now),
            )
            if (
                db.execute(
                    "SELECT attempts FROM login_budget WHERE bucket=?", (key,)
                ).fetchone()[0]
                > 10
            ):
                raise HTTPException(429, "Request limit reached.")
            row = db.execute(
                "SELECT * FROM users WHERE email=? AND active=1", (email,)
            ).fetchone()
            if row:
                token = issue(db, row["tenant_id"], email, row["role"], "reset", now)
                tasks.add_task(deliver, path, settings, email, token, "reset")
        return {"status": "accepted"}

    @api.post("/api/password/redeem", status_code=204)
    def redeem(body: Redemption):
        value = digest(body.token)
        invalid = HTTPException(400, "Account link is invalid or expired.")
        with connect(path) as db:
            if not db.execute(
                "SELECT 1 FROM account_links WHERE digest=? AND expires_at>?",
                (value, int(time.time())),
            ).fetchone():
                raise invalid
            password = HASHER.hash(body.password)
            with transaction(db):
                link = db.execute(
                    "DELETE FROM account_links WHERE digest=? AND expires_at>? RETURNING *",
                    (value, int(time.time())),
                ).fetchone()
                if not link:
                    raise invalid
                if link["purpose"] == "invite":
                    uid = str(uuid.uuid4())
                    try:
                        db.execute(
                            "INSERT INTO users(id,tenant_id,email,role,password_hash) VALUES(?,?,?,?,?)",
                            (
                                uid,
                                link["tenant_id"],
                                link["email"],
                                link["role"],
                                password,
                            ),
                        )
                    except sqlite3.IntegrityError:
                        raise invalid
                else:
                    row = db.execute(
                        "UPDATE users SET password_hash=? WHERE tenant_id=? AND email=? AND active=1 RETURNING id",
                        (password, link["tenant_id"], link["email"]),
                    ).fetchone()
                    if not row:
                        raise invalid
                    uid = row["id"]
                    db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
                db.execute(
                    "INSERT INTO access_log(tenant_id,actor,action,at) VALUES(?,?,?,?)",
                    (
                        link["tenant_id"],
                        uid,
                        link["purpose"] + "_redeemed",
                        int(time.time()),
                    ),
                )

    return api
