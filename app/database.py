import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = os.getenv("DB_PATH", str(BASE_DIR / "data" / "vulnscan.db"))


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                label TEXT,
                tools_json TEXT NOT NULL,
                scan_mode TEXT NOT NULL DEFAULT 'standard',
                status TEXT NOT NULL DEFAULT 'queued',
                current_step TEXT DEFAULT 'Menunggu antrean',
                progress INTEGER DEFAULT 0,
                discovered_hosts_json TEXT DEFAULT '[]',
                open_ports_json TEXT DEFAULT '[]',
                error_message TEXT,
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                tool TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                target_location TEXT NOT NULL,
                cve_id TEXT,
                cwe_id TEXT,
                cvss_score REAL,
                description TEXT,
                evidence TEXT,
                recommendation TEXT,
                references_json TEXT DEFAULT '[]',
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS tool_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                tool TEXT NOT NULL,
                command TEXT,
                output TEXT,
                duration_sec REAL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );
            """
        )


def add_finding(scan_id: int, item: dict):
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO findings (
                scan_id, tool, severity, title, target_location,
                cve_id, cwe_id, cvss_score, description,
                evidence, recommendation, references_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                item.get("tool", "unknown"),
                item.get("severity", "Info"),
                str(item.get("title", "Unnamed Finding"))[:250],
                str(item.get("target_location", "-"))[:300],
                item.get("cve_id") or "",
                item.get("cwe_id") or "",
                item.get("cvss_score"),
                item.get("description") or "",
                item.get("evidence") or "",
                item.get("recommendation") or "",
                json.dumps(item.get("references", []), ensure_ascii=False),
                utcnow_iso(),
            ),
        )


def add_tool_log(scan_id: int, tool: str, command: str, output: str, duration_sec: float):
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO tool_logs (scan_id, tool, command, output, duration_sec, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (scan_id, tool, command, output[:80000], round(duration_sec, 2), utcnow_iso()),
        )


def update_scan(scan_id: int, **fields):
    if not fields:
        return
    cols = ", ".join(f"{k} = ?" for k in fields.keys())
    vals = list(fields.values()) + [scan_id]
    with get_conn() as conn:
        conn.execute(f"UPDATE scans SET {cols} WHERE id = ?", vals)