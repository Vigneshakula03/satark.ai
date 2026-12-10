"""SQLite persistence layer for Satark AI users, profiles, scan history, and Detective AI reports."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from backend.config import settings
from backend.security import hash_password, redact_sensitive_text


class Database:
    """Thread-safe SQLite helper with user-scoped access control."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or settings.db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    profile_type TEXT NOT NULL DEFAULT 'general_user',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_history (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    scam_category TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    short_summary TEXT NOT NULL,
                    analysis_mode TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scan_history_owner
                ON scan_history (owner_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS detective_reports (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    potential_risk_level TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    exposed_items_json TEXT NOT NULL,
                    incident_summary TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_detective_owner
                ON detective_reports (owner_id, created_at DESC);
                """
            )
            # Clean schema ready for real user registrations and scoped guest sessions

    # --- Users ---
    def create_user(
        self, full_name: str, email: str, password_hash: str, profile_type: str
    ) -> dict:
        uid = f"usr-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO users (id, full_name, email, password_hash, profile_type, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (uid, full_name.strip(), email.lower(), password_hash, profile_type, now),
            )
        return {
            "id": uid,
            "full_name": full_name.strip(),
            "email": email.lower(),
            "profile_type": profile_type,
            "created_at": now,
        }

    def get_user_by_email(self, email: str) -> Optional[dict]:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE email = ?", (email.lower(),)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: str) -> Optional[dict]:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT id, full_name, email, profile_type, created_at FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def update_user_profile(self, user_id: str, profile_type: str) -> Optional[dict]:
        with self.connection() as conn:
            conn.execute(
                "UPDATE users SET profile_type = ? WHERE id = ?",
                (profile_type, user_id),
            )
        return self.get_user_by_id(user_id)

    # --- Scan History ---
    def add_scan_record(
        self,
        owner_id: str,
        scan_type: str,
        scam_category: str,
        risk_level: str,
        short_summary: str,
        analysis_mode: str,
        details: dict,
    ) -> str:
        scan_id = f"scan-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        safe_summary, _ = redact_sensitive_text(short_summary[:280])
        safe_details = dict(details)
        # Never persist raw sensitive uploaded text or images in scan history
        safe_details.pop("extracted_text", None)
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO scan_history (
                    id, owner_id, scan_type, scam_category, risk_level,
                    short_summary, analysis_mode, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    owner_id,
                    scan_type,
                    scam_category,
                    risk_level,
                    safe_summary,
                    analysis_mode,
                    json.dumps(safe_details),
                    now,
                ),
            )
        return scan_id

    def list_scan_history(self, owner_id: str, limit: int = 50) -> list[dict]:
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, scan_type, scam_category, risk_level, short_summary,
                       analysis_mode, details_json, created_at
                FROM scan_history
                WHERE owner_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (owner_id, limit),
            ).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            try:
                item["details"] = json.loads(item.pop("details_json"))
            except json.JSONDecodeError:
                item["details"] = {}
            results.append(item)
        return results

    def delete_scan_record(self, owner_id: str, scan_id: str) -> bool:
        with self.connection() as conn:
            cursor = conn.execute(
                "DELETE FROM scan_history WHERE id = ? AND owner_id = ?",
                (scan_id, owner_id),
            )
            return cursor.rowcount > 0

    def clear_scan_history(self, owner_id: str) -> int:
        with self.connection() as conn:
            cursor = conn.execute(
                "DELETE FROM scan_history WHERE owner_id = ?",
                (owner_id,),
            )
            return cursor.rowcount

    # --- Detective AI Reports ---
    def add_detective_report(
        self,
        owner_id: str,
        potential_risk_level: str,
        platform: str,
        exposed_items: list[str],
        incident_summary: str,
        report: dict,
    ) -> str:
        report_id = f"det-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        safe_summary, _ = redact_sensitive_text(incident_summary[:300])
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO detective_reports (
                    id, owner_id, potential_risk_level, platform,
                    exposed_items_json, incident_summary, report_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    owner_id,
                    potential_risk_level,
                    platform,
                    json.dumps(exposed_items),
                    safe_summary,
                    json.dumps(report),
                    now,
                ),
            )
        return report_id

    def list_detective_reports(self, owner_id: str, limit: int = 20) -> list[dict]:
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, potential_risk_level, platform, exposed_items_json,
                       incident_summary, report_json, created_at
                FROM detective_reports
                WHERE owner_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (owner_id, limit),
            ).fetchall()
        items = []
        for r in rows:
            row = dict(r)
            row["exposed_items"] = json.loads(row.pop("exposed_items_json"))
            row["report"] = json.loads(row.pop("report_json"))
            items.append(row)
        return items


db = Database()
