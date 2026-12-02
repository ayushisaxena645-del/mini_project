"""
SQLite Database Module — Team 21 (Upgraded v2)

Stores scan history safely in instance/history.db:
- Auto-initialises and migrates schema on startup.
- Stores safely masked previews (avoids raw OTPs/card numbers).
- Provides real database statistics for the dashboard.
- v2 additions: ml_score column, scan_duration column, improved stats.
"""

import json
import os
import re
import sqlite3
from contextlib import contextmanager
from typing import Dict, List, Optional

from modules import DATABASE_PATH


def get_db_path() -> str:
    return os.environ.get("TEAM21_DB_PATH", DATABASE_PATH)


def _connect(db_path: Optional[str] = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    # Enable WAL mode for better concurrent read performance
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def database_connection(db_path: Optional[str] = None):
    conn = _connect(db_path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def mask_sensitive_preview(text: str, max_len: int = 160) -> str:
    """
    Produce a safely truncated preview for scan history storage.
    Masks long digit sequences (OTPs, account/card numbers, Aadhaar).
    """
    if not text:
        return ""
    cleaned = " ".join(str(text).split())
    # Mask 6-19 consecutive digits
    masked = re.sub(
        r"\b\d{6,19}\b",
        lambda m: m.group(0)[:2] + "*" * (len(m.group(0)) - 4) + m.group(0)[-2:],
        cleaned,
    )
    if len(masked) > max_len:
        return masked[: max_len - 3] + "..."
    return masked


def init_db(db_path: Optional[str] = None) -> None:
    """Create the scans table if missing and migrate any legacy columns."""
    with database_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type        TEXT    NOT NULL DEFAULT 'url',
                target_preview   TEXT    NOT NULL DEFAULT '',
                url              TEXT    NOT NULL DEFAULT '',
                score            INTEGER,
                ml_score         INTEGER,
                risk_category    TEXT    NOT NULL DEFAULT 'LOW RISK',
                verdict          TEXT    NOT NULL DEFAULT 'LOW RISK',
                indicators_count INTEGER NOT NULL DEFAULT 0,
                summary          TEXT    NOT NULL DEFAULT '',
                result           TEXT    NOT NULL DEFAULT '{}',
                scan_duration_ms INTEGER,
                created          TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        # Inspect existing columns → seamless migration
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scans)").fetchall()
        }
        migrations = [
            ("scan_type",        "TEXT NOT NULL DEFAULT 'url'"),
            ("target_preview",   "TEXT NOT NULL DEFAULT ''"),
            ("risk_category",    "TEXT NOT NULL DEFAULT 'LOW RISK'"),
            ("indicators_count", "INTEGER NOT NULL DEFAULT 0"),
            ("summary",          "TEXT NOT NULL DEFAULT ''"),
            ("ml_score",         "INTEGER"),
            ("scan_duration_ms", "INTEGER"),
        ]
        for col_name, col_def in migrations:
            if col_name not in cols:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {col_name} {col_def}")

        # Back-fill legacy rows
        conn.execute(
            "UPDATE scans SET target_preview = url "
            "WHERE (target_preview IS NULL OR target_preview = '') AND url IS NOT NULL"
        )
        conn.execute(
            "UPDATE scans SET risk_category = verdict "
            "WHERE (risk_category IS NULL OR risk_category = '') AND verdict IS NOT NULL"
        )


def save_scan(
    scan_type: str,
    target_preview: str,
    score: Optional[int],
    risk_category: str,
    indicators_count: int,
    summary: str,
    result_dict: dict,
    ml_score: Optional[int] = None,
    scan_duration_ms: Optional[int] = None,
    db_path: Optional[str] = None,
) -> int:
    """Persist a completed scan record and return its row ID."""
    init_db(db_path)
    safe_preview = mask_sensitive_preview(target_preview, max_len=200)
    safe_summary = mask_sensitive_preview(summary, max_len=320)

    # Strip local temp paths from stored result
    sanitized = dict(result_dict)
    sanitized.pop("temp_path", None)
    sanitized.pop("file_path", None)

    with database_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                scan_type, target_preview, url, score, ml_score,
                risk_category, verdict, indicators_count,
                summary, result, scan_duration_ms
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_type,
                safe_preview,
                safe_preview,       # url column = same as preview
                score,
                ml_score,
                risk_category,
                risk_category,      # verdict mirrors risk_category
                int(indicators_count or 0),
                safe_summary,
                json.dumps(sanitized),
                scan_duration_ms,
            ),
        )
        return int(cur.lastrowid)


def get_recent_scans(limit: int = 50, db_path: Optional[str] = None) -> List[dict]:
    """Fetch recent scan summaries ordered newest first."""
    init_db(db_path)
    safe_limit = max(1, min(int(limit), 500))
    with database_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, scan_type, target_preview, url, score, ml_score,
                   risk_category, verdict, indicators_count,
                   summary, scan_duration_ms, created
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()

    items = []
    for row in rows:
        preview  = row["target_preview"] or row["url"] or ""
        category = row["risk_category"] or row["verdict"] or "UNKNOWN"
        items.append({
            "id":               row["id"],
            "scan_type":        row["scan_type"] or "url",
            "target_preview":   preview,
            "score":            row["score"],
            "ml_score":         row["ml_score"],
            "risk_category":    category,
            "indicators_count": row["indicators_count"] or 0,
            "summary":          row["summary"] or "",
            "scan_duration_ms": row["scan_duration_ms"],
            "created":          row["created"],
        })
    return items


def get_scan_by_id(scan_id: int, db_path: Optional[str] = None) -> Optional[dict]:
    """Retrieve full stored scan result JSON by scan ID."""
    init_db(db_path)
    with database_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, scan_type, target_preview, score, ml_score,
                   risk_category, scan_duration_ms, created, result
            FROM scans WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()
    if row is None:
        return None
    try:
        payload = json.loads(row["result"])
    except (json.JSONDecodeError, TypeError):
        payload = {}
    payload.setdefault("scan_id",          row["id"])
    payload.setdefault("scan_type",        row["scan_type"] or "url")
    payload.setdefault("ml_score",         row["ml_score"])
    payload.setdefault("scan_duration_ms", row["scan_duration_ms"])
    payload.setdefault("created",          row["created"])
    return payload


def get_stats(db_path: Optional[str] = None) -> Dict[str, object]:
    """Return real scan statistics computed directly from SQLite."""
    init_db(db_path)
    with database_connection(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) AS cnt FROM scans").fetchone()["cnt"]

        cat_rows = conn.execute(
            "SELECT COALESCE(NULLIF(risk_category,''), verdict) AS cat, COUNT(*) AS cnt "
            "FROM scans GROUP BY cat"
        ).fetchall()

        type_rows = conn.execute(
            "SELECT COALESCE(NULLIF(scan_type,''), 'url') AS stype, COUNT(*) AS cnt "
            "FROM scans GROUP BY stype"
        ).fetchall()

        avg_score = conn.execute(
            "SELECT AVG(score) AS avg_s FROM scans WHERE score IS NOT NULL"
        ).fetchone()["avg_s"]

        last_scan = conn.execute(
            "SELECT created FROM scans ORDER BY id DESC LIMIT 1"
        ).fetchone()

    high = medium = low = incomplete = 0
    for r in cat_rows:
        cat_u = (r["cat"] or "").upper()
        cnt   = int(r["cnt"])
        if "HIGH" in cat_u or cat_u == "PHISHING":
            high += cnt
        elif "MEDIUM" in cat_u or cat_u == "SUSPICIOUS":
            medium += cnt
        elif "LOW" in cat_u or cat_u == "SAFE":
            low += cnt
        else:
            incomplete += cnt

    by_type = {"url": 0, "message": 0, "image": 0}
    for r in type_rows:
        t = (r["stype"] or "url").lower()
        by_type[t] = by_type.get(t, 0) + int(r["cnt"])

    return {
        "total_scans":      int(total),
        "high_risk":        high,
        "medium_risk":      medium,
        "low_risk":         low,
        "incomplete":       incomplete,
        "by_type":          by_type,
        "average_score":    round(avg_score, 1) if avg_score is not None else None,
        "last_scan_at":     last_scan["created"] if last_scan else None,
    }


def delete_scan_by_id(scan_id: int, db_path: Optional[str] = None) -> bool:
    """Delete a single scan record by ID. Returns True if a row was deleted."""
    init_db(db_path)
    with database_connection(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return (cur.rowcount or 0) > 0


def clear_history(db_path: Optional[str] = None) -> int:
    """Delete all saved scan records and return deleted count."""
    init_db(db_path)
    with database_connection(db_path) as conn:
        cur = conn.execute("DELETE FROM scans")
        return int(cur.rowcount or 0)


def search_scans(
    query: str = "",
    scan_type: Optional[str] = None,
    risk_category: Optional[str] = None,
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[dict]:
    """
    Search scan history by keyword in preview, optionally filtered by
    scan_type and/or risk_category.
    """
    init_db(db_path)
    safe_limit = max(1, min(int(limit), 500))

    conditions = []
    params: List = []

    if query.strip():
        conditions.append("(target_preview LIKE ? OR summary LIKE ?)")
        q = f"%{query.strip()}%"
        params += [q, q]
    if scan_type:
        conditions.append("scan_type = ?")
        params.append(scan_type.lower())
    if risk_category:
        conditions.append("(risk_category = ? OR verdict = ?)")
        params += [risk_category, risk_category]

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    params.append(safe_limit)

    with database_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, scan_type, target_preview, score, ml_score,
                   risk_category, indicators_count, summary, created
            FROM scans {where}
            ORDER BY id DESC LIMIT ?
            """,
            params,
        ).fetchall()

    return [
        {
            "id":               row["id"],
            "scan_type":        row["scan_type"] or "url",
            "target_preview":   row["target_preview"] or "",
            "score":            row["score"],
            "ml_score":         row["ml_score"],
            "risk_category":    row["risk_category"] or "UNKNOWN",
            "indicators_count": row["indicators_count"] or 0,
            "summary":          row["summary"] or "",
            "created":          row["created"],
        }
        for row in rows
    ]
