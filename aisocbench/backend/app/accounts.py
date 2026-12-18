import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from argon2.exceptions import VerifyMismatchError

from . import auth
from .db import connect, transaction
from .cases import iso


class PasswordChange(BaseModel):
    currentPassword: str = Field(min_length=1, max_length=256)
    newPassword: str = Field(min_length=14, max_length=256)


class AccountState(BaseModel):
    active: bool


def router(path, user, check_csrf):
    api = APIRouter()

    @api.get("/api/account/history")
    def history(request: Request):
        with connect(path) as db:
            row = user(db, request)
            return {
                "items": [
                    {"action": item["action"], "at": iso(item["at"])}
                    for item in db.execute(
                        "SELECT action,at FROM access_log WHERE tenant_id=? AND actor=? ORDER BY id DESC LIMIT 50",
                        (row["tenant_id"], row["id"]),
                    )
                ]
            }

    @api.post("/api/account/password", status_code=204)
    def password(body: PasswordChange, request: Request):
        with connect(path) as db:
            row = user(db, request)
            check_csrf(request)
            try:
                auth.HASHER.verify(row["password_hash"], body.currentPassword)
            except VerifyMismatchError:
                raise HTTPException(403, "Current password is incorrect.")
            new_hash = auth.HASHER.hash(body.newPassword)
            with transaction(db):
                if not db.execute(
                    "UPDATE users SET password_hash=? WHERE id=? AND password_hash=? AND active=1",
                    (new_hash, row["id"], row["password_hash"]),
                ).rowcount:
                    raise HTTPException(409, "Account changed. Sign in again.")
                db.execute("DELETE FROM sessions WHERE user_id=?", (row["id"],))
                db.execute("DELETE FROM account_links WHERE email=?", (row["email"],))
                db.execute(
                    "INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                    (row["tenant_id"], row["id"], "password_changed", int(time.time())),
                )

    @api.patch("/api/users/{target}/active", status_code=204)
    def state(target: str, body: AccountState, request: Request):
        with connect(path) as db, transaction(db):
            row = user(db, request)
            check_csrf(request)
            if (
                row["role"] not in ("tenant_admin", "super_admin")
                or target == row["id"]
            ):
                raise HTTPException(403, "Account change is outside your permissions.")
            found = db.execute(
                "SELECT * FROM users WHERE tenant_id=? AND id=?",
                (row["tenant_id"], target),
            ).fetchone()
            if not found:
                raise HTTPException(404, "Account not found.")
            if found["role"] == "super_admin":
                raise HTTPException(403, "Platform account requires an operator.")
            db.execute(
                "UPDATE users SET active=? WHERE id=?", (int(body.active), target)
            )
            db.execute("DELETE FROM sessions WHERE user_id=?", (target,))
            db.execute(
                "DELETE FROM account_links WHERE tenant_id=? AND email=?",
                (row["tenant_id"], found["email"]),
            )
            db.execute(
                "INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                (
                    row["tenant_id"],
                    row["id"],
                    ("enabled:" if body.active else "suspended:") + target,
                    int(time.time()),
                ),
            )

    @api.get("/api/users")
    def users(request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in ("tenant_admin", "super_admin"):
                raise HTTPException(403, "Tenant administrator access required.")
            return {
                "items": [
                    dict(item)
                    for item in db.execute(
                        "SELECT id,email,role,active FROM users WHERE tenant_id=? ORDER BY email",
                        (row["tenant_id"],),
                    )
                ]
            }

    return api
