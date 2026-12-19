"""
storage.py — SQLite persistence layer for ThreatMind Health.

Stores and loads Pydantic models from schemas.py in a local SQLite database:
    - alerts                : incoming alert queue + status (PENDING / INVESTIGATED / RESOLVED)
    - reports               : STATELESS and HINDSIGHT InvestigationReport per alert
    - investigation_context : RuleFlags, RecalledMemory list, and reflection per alert
    - verdicts              : human AnalystVerdict per alert
    - demo_state            : key/value metadata (last seed time, demo flags)

Design:
    - Uses Python's built-in sqlite3 (no extra packages needed).
    - Stores each Pydantic model as validated JSON in a `payload` column, plus
      indexed columns (surface, timestamp, status, mode, verdict) for fast filtering.
    - Thread-safe via a lock + `check_same_thread=False` so Streamlit reruns never crash.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Optional

from backend.schemas import (
    Alert,
    AlertStatus,
    AnalystVerdict,
    DualInvestigationResult,
    InvestigationMode,
    InvestigationReport,
    RecalledMemory,
    RuleFlags,
    Surface,
    utc_now,
)

# Anchor default SQLite path to repo root so both SOC (port 8000) and Hospital Portal (port 8001)
# always share the exact same database regardless of the directory uvicorn is launched from.
DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "threatmind.db"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id        TEXT PRIMARY KEY,
    surface         TEXT NOT NULL,
    timestamp       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'PENDING',
    attack_chain_id TEXT,
    payload         TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_surface ON alerts(surface);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);

CREATE TABLE IF NOT EXISTS reports (
    alert_id    TEXT NOT NULL,
    mode        TEXT NOT NULL,
    risk_level  TEXT NOT NULL,
    confidence  REAL NOT NULL,
    payload     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (alert_id, mode),
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS investigation_context (
    alert_id               TEXT PRIMARY KEY,
    rule_flags_json        TEXT NOT NULL,
    recalled_memories_json TEXT NOT NULL,
    reflection             TEXT NOT NULL DEFAULT '',
    updated_at             TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS verdicts (
    alert_id    TEXT PRIMARY KEY,
    verdict     TEXT NOT NULL,
    note        TEXT,
    analyst_id  TEXT,
    timestamp   TEXT NOT NULL,
    payload     TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS demo_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_recall_cache (
    cache_key      TEXT PRIMARY KEY,
    bank_id        TEXT NOT NULL,
    memory_version TEXT NOT NULL,
    payload_json   TEXT NOT NULL,
    expires_at     REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recall_cache_bank_exp ON memory_recall_cache(bank_id, expires_at);
"""


def _norm_enum_value(value: Optional[str | Surface | AlertStatus | InvestigationMode]) -> Optional[str]:
    """Turn an Enum or messy string ('ehr_db') into its uppercase DB value ('EHR_DB')."""
    if value is None:
        return None
    if hasattr(value, "value"):
        return str(value.value)
    return str(value).strip().upper().replace(" ", "_").replace("-", "_")


class Storage:
    """SQLite backend for alerts, investigation reports, analyst verdicts, and demo state."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        if self.db_path != ":memory:":
            self._conn.execute("PRAGMA busy_timeout = 10000;")
            self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.execute("PRAGMA synchronous = NORMAL;")
        self._init_db()

    def _init_db(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(_SCHEMA_SQL)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ─────────────────────────────────────────────────────────
    # Alerts
    # ─────────────────────────────────────────────────────────
    def save_alert(self, alert: Alert, status: Optional[AlertStatus] = None) -> None:
        """Insert a new alert or update an existing one. Preserves status if not provided."""
        now = utc_now().isoformat()
        initial_status = (status or AlertStatus.PENDING).value
        with self._lock, self._conn:
            if status is None:
                self._conn.execute(
                    """
                    INSERT INTO alerts (alert_id, surface, timestamp, status, attack_chain_id, payload, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(alert_id) DO UPDATE SET
                        surface = excluded.surface,
                        timestamp = excluded.timestamp,
                        attack_chain_id = excluded.attack_chain_id,
                        payload = excluded.payload
                    """,
                    (
                        alert.alert_id,
                        alert.surface.value,
                        alert.timestamp.isoformat(),
                        initial_status,
                        alert.attack_chain_id,
                        alert.model_dump_json(),
                        now,
                    ),
                )
            else:
                self._conn.execute(
                    """
                    INSERT INTO alerts (alert_id, surface, timestamp, status, attack_chain_id, payload, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(alert_id) DO UPDATE SET
                        surface = excluded.surface,
                        timestamp = excluded.timestamp,
                        status = excluded.status,
                        attack_chain_id = excluded.attack_chain_id,
                        payload = excluded.payload
                    """,
                    (
                        alert.alert_id,
                        alert.surface.value,
                        alert.timestamp.isoformat(),
                        status.value,
                        alert.attack_chain_id,
                        alert.model_dump_json(),
                        now,
                    ),
                )

    def save_alerts(self, alerts: list[Alert]) -> int:
        """Bulk-save a list of alerts. Returns the number saved."""
        with self._lock:
            for alert in alerts:
                self.save_alert(alert)
        return len(alerts)

    def get_alert(self, alert_id: str) -> Optional[Alert]:
        """Fetch one alert by ID, or None if not found."""
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
        return Alert.model_validate_json(row["payload"]) if row else None

    def list_alerts(
        self,
        surface: Optional[Surface | str] = None,
        status: Optional[AlertStatus | str] = None,
    ) -> list[Alert]:
        """List alerts ordered chronologically, with optional surface/status filters."""
        clauses: list[str] = []
        params: list[str] = []
        if surface is not None:
            clauses.append("surface = ?")
            params.append(_norm_enum_value(surface))  # type: ignore[arg-type]
        if status is not None:
            clauses.append("status = ?")
            params.append(_norm_enum_value(status))  # type: ignore[arg-type]

        sql = "SELECT payload FROM alerts"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY timestamp ASC, alert_id ASC"

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [Alert.model_validate_json(r["payload"]) for r in rows]

    def get_alert_status(self, alert_id: str) -> Optional[AlertStatus]:
        """Return PENDING / INVESTIGATED / RESOLVED for an alert, or None if missing."""
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
        return AlertStatus(row["status"]) if row else None

    def update_alert_status(self, alert_id: str, status: AlertStatus) -> None:
        """Explicitly set an alert's queue status."""
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE alerts SET status = ? WHERE alert_id = ?",
                (status.value, alert_id),
            )

    # ─────────────────────────────────────────────────────────
    # Reports & Dual Investigation Context
    # ─────────────────────────────────────────────────────────
    def save_report(self, report: InvestigationReport) -> None:
        """Save (or replace) a STATELESS or HINDSIGHT report for an alert."""
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO reports (alert_id, mode, risk_level, confidence, payload, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id, mode) DO UPDATE SET
                    risk_level = excluded.risk_level,
                    confidence = excluded.confidence,
                    payload = excluded.payload,
                    created_at = excluded.created_at
                """,
                (
                    report.alert_id,
                    report.mode.value,
                    report.risk_level.value,
                    report.confidence,
                    report.model_dump_json(),
                    report.created_at.isoformat(),
                ),
            )
            # Advance status from PENDING -> INVESTIGATED (never downgrade RESOLVED)
            self._conn.execute(
                "UPDATE alerts SET status = ? WHERE alert_id = ? AND status = ?",
                (AlertStatus.INVESTIGATED.value, report.alert_id, AlertStatus.PENDING.value),
            )

    def get_report(
        self, alert_id: str, mode: InvestigationMode | str
    ) -> Optional[InvestigationReport]:
        """Fetch one report by alert_id and mode."""
        mode_val = _norm_enum_value(mode)
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM reports WHERE alert_id = ? AND mode = ?",
                (alert_id, mode_val),
            ).fetchone()
        return InvestigationReport.model_validate_json(row["payload"]) if row else None

    def get_reports_for_alert(self, alert_id: str) -> dict[InvestigationMode, InvestigationReport]:
        """Return {InvestigationMode: InvestigationReport} for an alert."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT mode, payload FROM reports WHERE alert_id = ?",
                (alert_id,),
            ).fetchall()
        return {
            InvestigationMode(r["mode"]): InvestigationReport.model_validate_json(r["payload"])
            for r in rows
        }

    def list_reports(
        self, mode: Optional[InvestigationMode | str] = None
    ) -> list[InvestigationReport]:
        """List all saved reports, optionally filtered by STATELESS or HINDSIGHT."""
        sql = "SELECT payload FROM reports"
        params: list[str] = []
        if mode is not None:
            sql += " WHERE mode = ?"
            params.append(_norm_enum_value(mode))  # type: ignore[arg-type]
        sql += " ORDER BY created_at ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [InvestigationReport.model_validate_json(r["payload"]) for r in rows]

    def save_dual_result(self, result: DualInvestigationResult) -> None:
        """Persist a full DualInvestigationResult (alert + both reports + flags + memories)."""
        now = utc_now().isoformat()
        memories_json = json.dumps(
            [m.model_dump(mode="json") for m in result.recalled_memories]
        )
        with self._lock, self._conn:
            self.save_alert(result.alert)
            self.save_report(result.stateless)
            self.save_report(result.hindsight)
            self._conn.execute(
                """
                INSERT INTO investigation_context
                    (alert_id, rule_flags_json, recalled_memories_json, reflection, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    rule_flags_json = excluded.rule_flags_json,
                    recalled_memories_json = excluded.recalled_memories_json,
                    reflection = excluded.reflection,
                    updated_at = excluded.updated_at
                """,
                (
                    result.alert.alert_id,
                    result.rule_flags.model_dump_json(),
                    memories_json,
                    result.reflection,
                    now,
                ),
            )

    def get_dual_result(self, alert_id: str) -> Optional[DualInvestigationResult]:
        """Rebuild a saved DualInvestigationResult for an alert, or None if incomplete."""
        alert = self.get_alert(alert_id)
        if alert is None:
            return None
        reports = self.get_reports_for_alert(alert_id)
        if InvestigationMode.STATELESS not in reports or InvestigationMode.HINDSIGHT not in reports:
            return None

        with self._lock:
            ctx = self._conn.execute(
                """
                SELECT rule_flags_json, recalled_memories_json, reflection
                FROM investigation_context WHERE alert_id = ?
                """,
                (alert_id,),
            ).fetchone()

        if ctx:
            rule_flags = RuleFlags.model_validate_json(ctx["rule_flags_json"])
            recalled = [
                RecalledMemory.model_validate(item)
                for item in json.loads(ctx["recalled_memories_json"])
            ]
            reflection = ctx["reflection"]
        else:
            rule_flags = RuleFlags()
            recalled = []
            reflection = ""

        return DualInvestigationResult(
            alert=alert,
            stateless=reports[InvestigationMode.STATELESS],
            hindsight=reports[InvestigationMode.HINDSIGHT],
            rule_flags=rule_flags,
            recalled_memories=recalled,
            reflection=reflection,
        )

    # ─────────────────────────────────────────────────────────
    # Analyst Verdicts
    # ─────────────────────────────────────────────────────────
    def save_verdict(self, verdict: AnalystVerdict) -> None:
        """Save (or update) an analyst's verdict and mark the alert RESOLVED."""
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO verdicts (alert_id, verdict, note, analyst_id, timestamp, payload)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    verdict = excluded.verdict,
                    note = excluded.note,
                    analyst_id = excluded.analyst_id,
                    timestamp = excluded.timestamp,
                    payload = excluded.payload
                """,
                (
                    verdict.alert_id,
                    verdict.verdict.value,
                    verdict.note,
                    verdict.analyst_id,
                    verdict.timestamp.isoformat(),
                    verdict.model_dump_json(),
                ),
            )
            self._conn.execute(
                "UPDATE alerts SET status = ? WHERE alert_id = ?",
                (AlertStatus.RESOLVED.value, verdict.alert_id),
            )

    def get_verdict(self, alert_id: str) -> Optional[AnalystVerdict]:
        """Fetch the analyst verdict for an alert, or None if unresolved."""
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM verdicts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
        return AnalystVerdict.model_validate_json(row["payload"]) if row else None

    def list_verdicts(self) -> list[AnalystVerdict]:
        """List all analyst verdicts ordered by timestamp."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM verdicts ORDER BY timestamp ASC"
            ).fetchall()
        return [AnalystVerdict.model_validate_json(r["payload"]) for r in rows]

    # ─────────────────────────────────────────────────────────
    # Demo State, Stats & Reset
    # ─────────────────────────────────────────────────────────
    def set_demo_state(self, key: str, value: str) -> None:
        """Store a demo state key/value pair (e.g. 'seeded_at', 'demo_mode')."""
        now = utc_now().isoformat()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO demo_state (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (key, value, now),
            )

    def get_demo_state(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """Read a demo state value, or return default if missing."""
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM demo_state WHERE key = ?",
                (key,),
            ).fetchone()
        return row["value"] if row else default

    def get_counts(self) -> dict[str, int]:
        """Return summary counts for the UI sidebar and status checks."""
        with self._lock:
            alerts = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            pending = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = ?", (AlertStatus.PENDING.value,)
            ).fetchone()[0]
            investigated = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = ?", (AlertStatus.INVESTIGATED.value,)
            ).fetchone()[0]
            resolved = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = ?", (AlertStatus.RESOLVED.value,)
            ).fetchone()[0]
            reports = self._conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            verdicts = self._conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0]
        return {
            "alerts": alerts,
            "pending": pending,
            "investigated": investigated,
            "resolved": resolved,
            "reports": reports,
            "verdicts": verdicts,
        }

    # ─────────────────────────────────────────────────────────
    # Dedicated Hindsight Recall Cache (TTL + Version Invalidation)
    # ─────────────────────────────────────────────────────────
    def get_recall_cache(self, cache_key: str, now_ts: float) -> Optional[str]:
        """Return non-expired cached recall JSON payload, or None on miss/expiry."""
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, expires_at FROM memory_recall_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now_ts:
                with self._conn:
                    self._conn.execute("DELETE FROM memory_recall_cache WHERE cache_key = ?", (cache_key,))
                return None
            return str(row["payload_json"])

    def set_recall_cache(
        self,
        cache_key: str,
        bank_id: str,
        memory_version: str,
        payload_json: str,
        expires_at: float,
    ) -> None:
        """Persist a version-scoped, TTL-bounded Hindsight recall cache entry."""
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO memory_recall_cache (cache_key, bank_id, memory_version, payload_json, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    bank_id = excluded.bank_id,
                    memory_version = excluded.memory_version,
                    payload_json = excluded.payload_json,
                    expires_at = excluded.expires_at
                """,
                (cache_key, bank_id, memory_version, payload_json, float(expires_at)),
            )

    def invalidate_recall_cache(self, bank_id: str) -> int:
        """Delete all cached recall entries for a bank after a retain/verdict/reset update."""
        with self._lock, self._conn:
            return int(
                self._conn.execute(
                    "DELETE FROM memory_recall_cache WHERE bank_id = ?",
                    (bank_id,),
                ).rowcount
            )

    def sweep_expired_recall_cache(self, now_ts: float) -> int:
        """Remove expired rows across all banks to keep SQLite cache compact."""
        with self._lock, self._conn:
            return int(
                self._conn.execute(
                    "DELETE FROM memory_recall_cache WHERE expires_at <= ?",
                    (float(now_ts),),
                ).rowcount
            )

    def count_recall_cache(self, bank_id: Optional[str] = None) -> int:
        with self._lock:
            if bank_id:
                return int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM memory_recall_cache WHERE bank_id = ?",
                        (bank_id,),
                    ).fetchone()[0]
                )
            return int(self._conn.execute("SELECT COUNT(*) FROM memory_recall_cache").fetchone()[0])

    def reset(self) -> None:
        """Wipe all tables cleanly so the demo can be replayed from scratch."""
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM verdicts")
            self._conn.execute("DELETE FROM investigation_context")
            self._conn.execute("DELETE FROM reports")
            self._conn.execute("DELETE FROM alerts")
            self._conn.execute("DELETE FROM demo_state")
            self._conn.execute("DELETE FROM memory_recall_cache")

    def seed_from_json(self, json_path: str | Path) -> int:
        """Load a JSON list of alert dicts (e.g. data/incidents.json) into the DB."""
        raw = json.loads(Path(json_path).read_text(encoding="utf-8"))
        alerts = [Alert.model_validate(item) for item in raw]
        count = self.save_alerts(alerts)
        self.set_demo_state("seeded_at", utc_now().isoformat())
        self.set_demo_state("seed_source", str(json_path))
        return count


__all__ = ["Storage", "DEFAULT_DB_PATH"]
