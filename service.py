"""Orchestrate the shared Alert, Storage, memory and investigator contracts."""
from __future__ import annotations

import os
import uuid
from pathlib import Path
from dotenv import load_dotenv
from agent import ThreatMindAgent
from memory import ThreatMindMemory
from rules import run_deterministic_checks
from schemas import (Alert, AnalystVerdict, DualInvestigationResult, InvestigationMode,
                     MemoryState, Surface, VerdictType)
from storage import Storage

load_dotenv()
ROOT = Path(__file__).resolve().parent


class ThreatMindService:
    def __init__(self, db_path=None, bank_id=None):
        # Use a separate database for the new schema, preserving older local databases.
        path = db_path or os.getenv("THREATMIND_DB_PATH", "data/threatmind_v2.db")
        if str(path) == "data/threatmind.db":
            path = "data/threatmind_v2.db"
        self.storage = Storage(path)
        self.storage.seed_from_json(ROOT / "data" / "incidents.json")
        self.memory = ThreatMindMemory(self.storage, bank_id=bank_id)
        self.agent = ThreatMindAgent()

    def list_alerts(self):
        return self.storage.list_alerts()

    def get_alert(self, alert_id):
        return self.storage.get_alert(alert_id)

    def investigate_single(self, alert, mode):
        flags = run_deterministic_checks(alert)
        memories = self.memory.recall_related(alert)[0] if mode == InvestigationMode.HINDSIGHT else []
        report = self.agent.investigate(alert, flags, mode, memories)
        self.storage.save_report(report)
        return report

    def run_side_by_side(self, alert_id):
        alert = self.get_alert(alert_id)
        if not alert:
            raise ValueError("Alert not found")
        flags = run_deterministic_checks(alert)
        memories, backend = self.memory.recall_related(alert)
        baseline = self.agent.investigate(alert, flags, InvestigationMode.STATELESS)
        assisted = self.agent.investigate(alert, flags, InvestigationMode.HINDSIGHT, memories)
        result = DualInvestigationResult(alert=alert, stateless=baseline, hindsight=assisted,
            rule_flags=flags, recalled_memories=memories)
        self.storage.save_dual_result(result)
        return result, backend

    def submit_verdict(self, alert_id, verdict, note=""):
        alert = self.get_alert(alert_id)
        if not alert:
            raise ValueError("Alert not found")
        feedback = AnalystVerdict(alert_id=alert_id, verdict=verdict, note=note)
        report = self.storage.get_report(alert_id, InvestigationMode.HINDSIGHT)
        record = self.memory.retain_incident(alert, feedback, report)
        self.storage.save_verdict(feedback)
        return feedback, record

    def seed_demo_memory(self):
        self.memory.reset_bank()
        for alert in self.list_alerts():
            role = alert.metadata.get("demo_role")
            if role in {"seed_threat", "seed_fp"}:
                verdict = VerdictType.CONFIRMED_THREAT if role == "seed_threat" else VerdictType.FALSE_POSITIVE
                self.submit_verdict(alert.alert_id, verdict, "Curated synthetic demo verdict.")

    def add_custom_alert(self, surface, account, description):
        alert = Alert(alert_id="CUSTOM-" + uuid.uuid4().hex[:10], surface=surface,
                      account=account, description=description, timestamp=__import__("schemas").utc_now(),
                      metadata={"is_custom": True})
        self.storage.save_alert(alert)
        return alert

    def system_status(self):
        return {"memory": self.memory.status_summary(), "agent": self.agent.status_summary()}
