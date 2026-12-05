"""SQLite inventory of scans and classified cryptographic assets."""

from __future__ import annotations

import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "ecdat.db")


def _connect(db_path: str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_inventory_db(db_path: str = DB_PATH) -> None:
    """Create inventory tables if they do not exist."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                source TEXT NOT NULL,
                created_at TEXT NOT NULL,
                posture_score INTEGER,
                summary_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                user_id INTEGER,
                name TEXT NOT NULL,
                asset_type TEXT,
                location TEXT,
                line_number INTEGER,
                severity TEXT,
                quantum_status TEXT,
                business_criticality TEXT,
                data_lifetime TEXT,
                mosca_category TEXT,
                mosca_unsafe INTEGER,
                alternative TEXT,
                detail_json TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )
            """
        )
        conn.commit()


def save_scan(
    *,
    user_id: Optional[int],
    source: str,
    created_at: str,
    posture_score: int,
    summary: Dict[str, Any],
    findings: List[Dict[str, Any]],
    db_path: str = DB_PATH,
) -> int:
    """Persist one scan and its assets. Returns the scan id."""
    init_inventory_db(db_path)
    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (user_id, source, created_at, posture_score, summary_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, source, created_at, posture_score, json.dumps(summary)),
        )
        scan_id = int(cursor.lastrowid)
        for item in findings:
            mosca = item.get("mosca") or {}
            location = item.get("file_name") or item.get("asset")
            line = item.get("line_number")
            conn.execute(
                """
                INSERT INTO assets (
                    scan_id, user_id, name, asset_type, location, line_number,
                    severity, quantum_status, business_criticality, data_lifetime,
                    mosca_category, mosca_unsafe, alternative, detail_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    user_id,
                    str(item.get("algorithm") or "unknown"),
                    item.get("asset_type"),
                    location,
                    int(line) if isinstance(line, int) else None,
                    item.get("severity"),
                    item.get("quantum_status"),
                    item.get("business_criticality"),
                    item.get("data_lifetime"),
                    mosca.get("mosca_category"),
                    1 if mosca.get("quantum_unsafe_in_time") else 0,
                    item.get("pqc_alternative"),
                    json.dumps(item),
                ),
            )
        conn.commit()
    return scan_id


def list_scans(user_id: Optional[int], limit: int = 20, db_path: str = DB_PATH) -> List[Dict[str, Any]]:
    """Return recent scans for the signed-in user."""
    init_inventory_db(db_path)
    with _connect(db_path) as conn:
        if user_id is None:
            rows = conn.execute(
                """
                SELECT id, source, created_at, posture_score, summary_json
                FROM scans ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, source, created_at, posture_score, summary_json
                FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
    scans = []
    for row in rows:
        scans.append(
            {
                "scan_id": row["id"],
                "source": row["source"],
                "created_at": row["created_at"],
                "posture_score": row["posture_score"],
                "summary": json.loads(row["summary_json"]),
            }
        )
    return scans


def load_scan(scan_id: int, user_id: Optional[int], db_path: str = DB_PATH) -> Optional[Dict[str, Any]]:
    """Load one scan and its assets, scoped to the owner when user_id is set."""
    init_inventory_db(db_path)
    with _connect(db_path) as conn:
        if user_id is None:
            scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        else:
            scan = conn.execute(
                "SELECT * FROM scans WHERE id = ? AND user_id = ?",
                (scan_id, user_id),
            ).fetchone()
        if not scan:
            return None
        assets = conn.execute(
            "SELECT detail_json FROM assets WHERE scan_id = ? ORDER BY id",
            (scan_id,),
        ).fetchall()
    return {
        "scan_id": scan["id"],
        "source": scan["source"],
        "created_at": scan["created_at"],
        "posture_score": scan["posture_score"],
        "summary": json.loads(scan["summary_json"]),
        "findings": [json.loads(row["detail_json"]) for row in assets],
    }
