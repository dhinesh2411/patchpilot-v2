"""SQLite storage layer: schema, helpers and hash-chained audit log."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterable

from . import config

_LOCK = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    ip TEXT,
    os TEXT NOT NULL,
    os_family TEXT NOT NULL,
    os_version TEXT,
    package_manager TEXT,
    environment TEXT NOT NULL,
    criticality TEXT NOT NULL,
    business_unit TEXT,
    owner TEXT,
    exposure TEXT NOT NULL DEFAULT 'internal',
    tags TEXT NOT NULL DEFAULT '[]',
    source TEXT,
    application_id TEXT,
    last_seen TEXT
);
CREATE TABLE IF NOT EXISTS vulns (
    id TEXT PRIMARY KEY,
    cve TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    cvss REAL NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'medium',
    epss REAL NOT NULL DEFAULT 0,
    kev INTEGER NOT NULL DEFAULT 0,
    threat_actor TEXT,
    exploit_available INTEGER NOT NULL DEFAULT 0,
    published TEXT,
    cwe TEXT,
    source TEXT
);
CREATE TABLE IF NOT EXISTS patches (
    id TEXT PRIMARY KEY,
    cve TEXT NOT NULL,
    cves TEXT NOT NULL DEFAULT '[]',
    package TEXT NOT NULL,
    package_manager TEXT NOT NULL,
    fixed_version TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'package',
    reboot_required INTEGER NOT NULL DEFAULT 0,
    size_mb REAL NOT NULL DEFAULT 0,
    supersedes TEXT,
    eol INTEGER NOT NULL DEFAULT 0,
    source TEXT,
    notes TEXT,
    alt_remediation TEXT,
    restart_service TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    cve TEXT NOT NULL,
    package TEXT NOT NULL,
    installed_version TEXT,
    fixed_version TEXT,
    package_manager TEXT,
    patch_id TEXT,
    patch_available INTEGER NOT NULL DEFAULT 1,
    eol INTEGER NOT NULL DEFAULT 0,
    exposure TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    risk_score REAL NOT NULL DEFAULT 0,
    priority TEXT NOT NULL DEFAULT 'P3',
    rank INTEGER,
    sla_due TEXT,
    detected_at TEXT,
    decision TEXT,
    decision_reason TEXT,
    policy_id TEXT,
    decision_autonomous INTEGER NOT NULL DEFAULT 0,
    sim TEXT,
    closed_at TEXT,
    verified_at TEXT,
    updated_at TEXT,
    evidence TEXT,
    alt_remediation TEXT
);
CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    environment TEXT NOT NULL DEFAULT '*',
    min_risk_autonomous REAL NOT NULL DEFAULT 55,
    require_approval_above_risk REAL NOT NULL DEFAULT 92,
    require_approval_on_reboot INTEGER NOT NULL DEFAULT 0,
    reboot_allowed INTEGER NOT NULL DEFAULT 1,
    canary_enabled INTEGER NOT NULL DEFAULT 1,
    max_concurrent INTEGER NOT NULL DEFAULT 4,
    max_parallel_agents INTEGER NOT NULL DEFAULT 8,
    enforce_window INTEGER NOT NULL DEFAULT 0,
    window_start TEXT NOT NULL DEFAULT '00:00',
    window_end TEXT NOT NULL DEFAULT '06:00',
    retry_limit INTEGER NOT NULL DEFAULT 2,
    auto_rollback INTEGER NOT NULL DEFAULT 1,
    allow_mitigation INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    requested_by TEXT,
    reason TEXT,
    risk_score REAL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT,
    decided_at TEXT,
    decided_by TEXT
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    run_id TEXT,
    finding_id TEXT NOT NULL,
    asset_id TEXT,
    patch_id TEXT,
    cve TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    stage TEXT,
    attempt INTEGER NOT NULL DEFAULT 1,
    canary INTEGER NOT NULL DEFAULT 0,
    execution_mode TEXT NOT NULL DEFAULT 'simulated',
    lease_id TEXT,
    started_at TEXT,
    finished_at TEXT,
    duration_ms INTEGER,
    precheck TEXT,
    output TEXT,
    postcheck TEXT,
    rollback TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    run_id TEXT,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    parent_id TEXT,
    depth INTEGER NOT NULL DEFAULT 0,
    finding_id TEXT,
    task TEXT,
    status TEXT NOT NULL DEFAULT 'spawned',
    created_at TEXT,
    started_at TEXT,
    finished_at TEXT,
    duration_ms INTEGER,
    result TEXT
);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'manual',
    status TEXT NOT NULL DEFAULT 'running',
    started_at TEXT,
    finished_at TEXT,
    findings_total INTEGER DEFAULT 0,
    findings_processed INTEGER DEFAULT 0,
    verified INTEGER DEFAULT 0,
    awaiting_approval INTEGER DEFAULT 0,
    deferred INTEGER DEFAULT 0,
    mitigated INTEGER DEFAULT 0,
    failed INTEGER DEFAULT 0,
    rolled_back INTEGER DEFAULT 0,
    summary TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT,
    prev_hash TEXT,
    hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_entity ON events(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_agents_run ON agents(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS llm_notes (
    finding_id TEXT PRIMARY KEY,
    note TEXT NOT NULL,
    model TEXT,
    source TEXT,
    created_at TEXT
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def connect() -> sqlite3.Connection:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(config.DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def session():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def locked_session():
    with _LOCK:
        with session() as conn:
            yield conn


def rows(sql: str, params: Iterable[Any] = ()) -> list[dict]:
    with session() as conn:
        return [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]


def one(sql: str, params: Iterable[Any] = ()) -> dict | None:
    with session() as conn:
        r = conn.execute(sql, tuple(params)).fetchone()
        return dict(r) if r else None


def execute(sql: str, params: Iterable[Any] = ()) -> None:
    with locked_session() as conn:
        conn.execute(sql, tuple(params))


def table_names(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def init_db() -> None:
    with locked_session() as conn:
        conn.executescript(SCHEMA)
        # Lightweight in-place migrations for existing databases.
        cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        if "llm_priority" not in cols:
            conn.execute("ALTER TABLE findings ADD COLUMN llm_priority TEXT")
        if "llm_rationale" not in cols:
            conn.execute("ALTER TABLE findings ADD COLUMN llm_rationale TEXT")


def log_event(conn: sqlite3.Connection, entity_type: str, entity_id: str | None, actor: str, action: str, detail: Any = None, ts: str | None = None) -> None:
    """Append to the immutable hash-chained audit trail (caller owns transaction)."""
    ts = ts or now_iso()
    detail_text = detail if isinstance(detail, str) else json.dumps(detail or {}, ensure_ascii=False, sort_keys=True)
    prev = conn.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev[0] if prev else "GENESIS"
    payload = f"{prev_hash}|{ts}|{entity_type}|{entity_id or ''}|{actor}|{action}|{detail_text}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    conn.execute(
        "INSERT INTO events (ts, entity_type, entity_id, actor, action, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
        (ts, entity_type, entity_id, actor, action, detail_text, prev_hash, digest),
    )


def get_setting(key: str, default: str | None = None) -> str | None:
    row = one("SELECT value FROM meta WHERE key=?", (key,))
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    with locked_session() as conn:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))


def event(entity_type: str, entity_id: str | None, actor: str, action: str, detail: Any = None) -> None:
    with locked_session() as conn:
        log_event(conn, entity_type, entity_id, actor, action, detail)


def verify_audit_chain() -> tuple[bool, int, str | None]:
    with session() as conn:
        prev_hash = "GENESIS"
        count = 0
        for row in conn.execute("SELECT * FROM events ORDER BY id ASC"):
            payload = f"{prev_hash}|{row['ts']}|{row['entity_type']}|{row['entity_id'] or ''}|{row['actor']}|{row['action']}|{row['detail'] or ''}"
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if row["prev_hash"] != prev_hash or row["hash"] != digest:
                return False, count, f"chain broken at event {row['id']}"
            prev_hash = row["hash"]
            count += 1
        return True, count, None
