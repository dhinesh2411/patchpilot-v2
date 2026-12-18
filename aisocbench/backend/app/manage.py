import argparse
import getpass
import os
import time

from .application_registry import ensure_supported_endpoints
from .auth import HASHER, ROLES, create_user
from .db import connect, database_path, migrate, transaction
from .env_loader import autoload_dotenv


def ensure_user(db, tenant, email, password, role):
    """Create the account, or reset its password and role if it already exists."""
    row = db.execute(
        "SELECT id, tenant_id FROM users WHERE email=?", (email.strip().lower(),)
    ).fetchone()
    if row is None:
        create_user(db, tenant, email, password, role)
        with transaction(db):
            ensure_supported_endpoints(db, tenant)
        return "created"
    if not 14 <= len(password) <= 256:
        raise ValueError("Choose a password of 14–256 characters.")
    with transaction(db):
        db.execute(
            "UPDATE users SET password_hash=?, role=?, active=1 WHERE id=?",
            (HASHER.hash(password), role, row[0]),
        )
        db.execute("DELETE FROM login_budget")
        db.execute(
            "INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
            (row[1], row[0], "password_reset_local", int(time.time())),
        )
        ensure_supported_endpoints(db, row[1])
    return "updated"


def main():
    autoload_dotenv()
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="command", required=True)
    subs.add_parser("migrate")
    for name in ("provision", "ensure-user"):
        sub = subs.add_parser(name)
        sub.add_argument("--tenant", required=True)
        sub.add_argument("--email", required=True)
        sub.add_argument("--role", required=True, choices=ROLES)
    args = parser.parse_args()
    path = database_path()
    migrate(path)
    if args.command in ("provision", "ensure-user"):
        pwd = os.environ.pop("SOC_INITIAL_PASSWORD", None) or getpass.getpass(
            "Password: "
        )
        with connect(path) as db:
            if args.command == "provision":
                create_user(db, args.tenant, args.email, pwd, args.role)
                print("Account provisioned.")
            else:
                print(f"Account {ensure_user(db, args.tenant, args.email, pwd, args.role)}.")


if __name__ == "__main__":
    main()
