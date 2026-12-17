"""SQLite persistence layer for alerts, investigations, verdicts, and memory logs."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional

from schemas import (
    AnalystFeedback,
    InvestigationMode,
    InvestigationResult,
    RetainedMemoryRecord,
    SecurityAlert,
    Verdict,
)


class ThreatMindStorage:
    """Manages local SQLite state for ThreatMind Health."""

    def __init__(
        self,
        db_path: Optional[str] = None,
        incidents_path: Optional[str] = None,
    ) -> None:
        base_dir = Path(__file__).resolve().parent
        resolved_db = db_path or os.getenv("THREATMIND_DB_PATH", "data/threatmind.db")
        self.db_path = Path(resolved_db)
        if not self.db_path.is_absolute():
            self.db_path = base_dir / self.db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.incidents_path = (
            Path(incidents_path)
            if incidents_path
            else base_dir / "data" / "incidents.json"
        )
        self._init_db()
        self.ensure_default_alerts_loaded()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    surface TEXT NOT NULL,
                    is_custom INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS investigations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS verdicts (
                    alert_id TEXT PRIMARY KEY,
                    verdict TEXT NOT NULL,
                    analyst_note TEXT NOT NULL,
                    reviewed_by TEXT NOT NULL,
                    reviewed_at TEXT NOT NULL,
                    retained_in_hindsight INTEGER NOT NULL DEFAULT 0,
                    memory_backend TEXT NOT NULL DEFAULT 'none'
                );

                CREATE TABLE IF NOT EXISTS retained_memories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    bank_id TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    content TEXT NOT NULL,
                    context TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    backend TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def ensure_default_alerts_loaded(self) -> None:
        """Seed alerts table from data/incidents.json if alerts are missing."""
        if not self.incidents_path.exists():
            return
        raw_items = json.loads(self.incidents_path.read_text(encoding="utf-8"))
        with self._connect() as conn:
            for item in raw_items:
                alert = SecurityAlert.model_validate(item)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO alerts (id, timestamp, surface, is_custom, payload_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        alert.id,
                        alert.timestamp,
                        alert.surface.value,
                        int(alert.is_custom),
                        alert.model_dump_json(),
                    ),
                )

    def list_alerts(self) -> List[SecurityAlert]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM alerts ORDER BY timestamp ASC, id ASC"
            ).fetchall()
        return [SecurityAlert.model_validate_json(r["payload_json"]) for r in rows]

    def get_alert(self, alert_id: str) -> Optional[SecurityAlert]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
        if not row:
            return None
        return SecurityAlert.model_validate_json(row["payload_json"])

    def save_alert(self, alert: SecurityAlert) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO alerts (id, timestamp, surface, is_custom, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    alert.id,
                    alert.timestamp,
                    alert.surface.value,
                    int(alert.is_custom),
                    alert.model_dump_json(),
                ),
            )

    def save_investigation(self, result: InvestigationResult) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO investigations
                    (alert_id, mode, risk_score, severity, classification, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.alert_id,
                    result.mode.value,
                    result.risk_score,
                    result.severity.value,
                    result.classification,
                    result.model_dump_json(),
                    result.created_at,
                ),
            )

    def get_latest_investigation(
        self, alert_id: str, mode: InvestigationMode
    ) -> Optional[InvestigationResult]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT payload_json FROM investigations
                WHERE alert_id = ? AND mode = ?
                ORDER BY id DESC LIMIT 1
                """,
                (alert_id, mode.value),
            ).fetchone()
        if not row:
            return None
        return InvestigationResult.model_validate_json(row["payload_json"])

    def list_investigations(self, limit: int = 200) -> List[InvestigationResult]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM investigations ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [InvestigationResult.model_validate_json(r["payload_json"]) for r in rows]

    def save_verdict(self, feedback: AnalystFeedback) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO verdicts
                    (alert_id, verdict, analyst_note, reviewed_by, reviewed_at, retained_in_hindsight, memory_backend)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    feedback.alert_id,
                    feedback.verdict.value,
                    feedback.analyst_note,
                    feedback.reviewed_by,
                    feedback.reviewed_at,
                    int(feedback.retained_in_hindsight),
                    feedback.memory_backend,
                ),
            )

    def get_verdict(self, alert_id: str) -> Optional[AnalystFeedback]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM verdicts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
        if not row:
            return None
        return AnalystFeedback(
            alert_id=row["alert_id"],
            verdict=Verdict(row["verdict"]),
            analyst_note=row["analyst_note"],
            reviewed_by=row["reviewed_by"],
            reviewed_at=row["reviewed_at"],
            retained_in_hindsight=bool(row["retained_in_hindsight"]),
            memory_backend=row["memory_backend"],
        )

    def list_verdicts(self) -> Dict[str, AnalystFeedback]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM verdicts").fetchall()
        return {
            r["alert_id"]: AnalystFeedback(
                alert_id=r["alert_id"],
                verdict=Verdict(r["verdict"]),
                analyst_note=r["analyst_note"],
                reviewed_by=r["reviewed_by"],
                reviewed_at=r["reviewed_at"],
                retained_in_hindsight=bool(r["retained_in_hindsight"]),
                memory_backend=r["memory_backend"],
            )
            for r in rows
        }

    def save_retained_memory(self, record: RetainedMemoryRecord) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO retained_memories
                    (alert_id, bank_id, verdict, content, context, metadata_json, backend, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.alert_id,
                    record.bank_id,
                    record.verdict,
                    record.content,
                    record.context,
                    json.dumps(record.metadata),
                    record.backend,
                    record.created_at,
                ),
            )
            return int(cur.lastrowid)

    def list_retained_memories(
        self, bank_id: Optional[str] = None
    ) -> List[RetainedMemoryRecord]:
        with self._connect() as conn:
            if bank_id:
                rows = conn.execute(
                    """
                    SELECT * FROM retained_memories
                    WHERE bank_id = ?
                    ORDER BY id DESC
                    """,
                    (bank_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM retained_memories ORDER BY id DESC"
                ).fetchall()
        return [
            RetainedMemoryRecord(
                id=r["id"],
                alert_id=r["alert_id"],
                bank_id=r["bank_id"],
                verdict=r["verdict"],
                content=r["content"],
                context=r["context"],
                metadata=json.loads(r["metadata_json"] or "{}"),
                backend=r["backend"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def get_state(self, key: str, default: str = "") -> str:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM app_state WHERE key = ?", (key,)
            ).fetchone()
        return row["value"] if row else default

    def set_state(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO app_state (key, value) VALUES (?, ?)",
                (key, value),
            )

    def reset_runtime_tables(self, clear_custom_alerts: bool = False) -> None:
        """Clear verdicts, investigations, and local memory audit log for clean demo resets."""
        with self._connect() as conn:
            conn.execute("DELETE FROM investigations")
            conn.execute("DELETE FROM verdicts")
            conn.execute("DELETE FROM retained_memories")
            if clear_custom_alerts:
                conn.execute("DELETE FROM alerts WHERE is_custom = 1")
        self.ensure_default_alerts_loaded()
