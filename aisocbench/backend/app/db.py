import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

APP_ID = 0x53565832


def database_path():
    return Path(os.environ.get("SOC_DB", "./data/soc-workbench.db")).resolve()


@contextmanager
def connect(path):
    db = sqlite3.connect(path, timeout=10, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        yield db
    finally:
        db.close()


@contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def migrate(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with connect(path) as db:
        identifier, populated = db.execute(
            "SELECT application_id, EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table') FROM pragma_application_id"
        ).fetchone()
        if identifier != APP_ID and (identifier or populated):
            raise RuntimeError(
                "Database belongs to another application. Select a new rebuild database."
            )
        db.execute("PRAGMA journal_mode=WAL")
        with transaction(db):
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations(version TEXT PRIMARY KEY)"
            )
            for file in sorted(Path(__file__).with_name("migrations").glob("*.sql")):
                if db.execute(
                    "SELECT 1 FROM schema_migrations WHERE version=?", (file.name,)
                ).fetchone():
                    continue
                statement = ""
                for character in file.read_text(encoding="utf-8-sig"):
                    statement += character
                    if character == ";" and sqlite3.complete_statement(statement):
                        db.execute(statement)
                        statement = ""
                if statement.strip():
                    raise RuntimeError(f"Incomplete SQL in {file.name}")
                db.execute("INSERT INTO schema_migrations VALUES (?)", (file.name,))
