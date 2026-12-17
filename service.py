"""Backend orchestration service connecting storage, rules, Hindsight memory, and Groq agent."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv

from agent import ThreatMindAgent
from memory import ThreatMindMemory
from rules import run_deterministic_checks
from schemas import (
    AlertEntities,
    AnalystFeedback,
    InvestigationMode,
    InvestigationResult,
    RecalledMemory,
    RetainedMemoryRecord,
    SecurityAlert,
    SecuritySurface,
    Verdict,
)
from storage import ThreatMindStorage

load_dotenv()

SEED_ANALYST_NOTES: Dict[str, str] = {
    "INC-001": (
        "Confirmed prompt-injection reconnaissance against Oncology-Cohort-B via SymptomAssist-Pro. "
        "Watch for paraphrased follow-up prompts from other staff accounts or slow FHIR queries tied to SymptomAssist-Pro."
    ),
    "INC-005": (
        "Confirmed inappropriate cross-department snooping by billing account b.verma into Psychiatry notes "
        "without an active billing dispute ticket."
    ),
    "INC-009": (
        "Confirmed unapproved OAuth scope escalation by third-party app WellTrack-Bot to DiagnosticReport.read "
        "targeting specialty lab records."
    ),
    "INC-012": (
        "Verified legitimate 2:00 AM Emergency Medicine night-shift handover on managed ER Trauma Bay terminal. "
        "All charts belonged to active ER board with zero external egress — approved clinical routine."
    ),
    "INC-014": (
        "Verified nightly 3:00 AM Radiology PACS QA checksum job running from isolated imaging VLAN 10.20.8.5 "
        "with zero external traffic — approved maintenance routine."
    ),
}


class ThreatMindService:
    """High-level application façade for Streamlit UI and benchmark scripts."""

    def __init__(
        self,
        db_path: Optional[str] = None,
        bank_id: Optional[str] = None,
    ) -> None:
        self.storage = ThreatMindStorage(db_path=db_path)
        self.memory = ThreatMindMemory(storage=self.storage, bank_id=bank_id)
        self.agent = ThreatMindAgent()

    def system_status(self) -> Dict[str, Any]:
        return {
            "memory": self.memory.status_summary(),
            "agent": self.agent.status_summary(),
            "alert_count": len(self.storage.list_alerts()),
            "verdict_count": len(self.storage.list_verdicts()),
        }

    def list_alerts(self) -> List[SecurityAlert]:
        return self.storage.list_alerts()

    def get_alert(self, alert_id: str) -> Optional[SecurityAlert]:
        return self.storage.get_alert(alert_id)

    def get_verdicts(self) -> Dict[str, AnalystFeedback]:
        return self.storage.list_verdicts()

    def investigate_single(
        self,
        alert: SecurityAlert,
        mode: InvestigationMode,
    ) -> InvestigationResult:
        rule_hits = run_deterministic_checks(alert)
        recalled: List[RecalledMemory] = []
        mem_backend = "none"

        if mode == InvestigationMode.HINDSIGHT:
            recalled, mem_backend = self.memory.recall_related(alert=alert, top_k=6)

        result = self.agent.investigate(
            alert=alert,
            rule_hits=rule_hits,
            mode=mode,
            recalled_memories=recalled,
            memory_backend=mem_backend,
        )
        self.storage.save_investigation(result)
        return result

    def run_side_by_side(
        self, alert_id: str
    ) -> Tuple[InvestigationResult, InvestigationResult]:
        """Run both Stateless (Before) and Hindsight (After) investigations on an alert."""
        alert = self.storage.get_alert(alert_id)
        if not alert:
            raise ValueError(f"Alert '{alert_id}' not found.")

        stateless_res = self.investigate_single(alert, InvestigationMode.STATELESS)
        hindsight_res = self.investigate_single(alert, InvestigationMode.HINDSIGHT)
        return stateless_res, hindsight_res

    def get_cached_comparison(
        self, alert_id: str
    ) -> Tuple[Optional[InvestigationResult], Optional[InvestigationResult]]:
        return (
            self.storage.get_latest_investigation(alert_id, InvestigationMode.STATELESS),
            self.storage.get_latest_investigation(alert_id, InvestigationMode.HINDSIGHT),
        )

    def submit_verdict(
        self,
        alert_id: str,
        verdict: Verdict,
        analyst_note: str = "",
        reviewed_by: str = "soc.analyst",
    ) -> Tuple[AnalystFeedback, RetainedMemoryRecord]:
        """Save analyst verdict in SQLite and immediately retain it in Hindsight memory."""
        alert = self.storage.get_alert(alert_id)
        if not alert:
            raise ValueError(f"Alert '{alert_id}' not found.")

        latest_inv = self.storage.get_latest_investigation(
            alert_id, InvestigationMode.HINDSIGHT
        ) or self.storage.get_latest_investigation(alert_id, InvestigationMode.STATELESS)

        retained_ok, backend_used, mem_record = self.memory.retain_incident(
            alert=alert,
            verdict=verdict,
            analyst_note=analyst_note,
            investigation=latest_inv,
        )

        feedback = AnalystFeedback(
            alert_id=alert_id,
            verdict=verdict,
            analyst_note=analyst_note,
            reviewed_by=reviewed_by,
            retained_in_hindsight=retained_ok,
            memory_backend=backend_used,
        )
        self.storage.save_verdict(feedback)
        return feedback, mem_record

    def seed_demo_memory(self, reset_first: bool = True) -> List[RetainedMemoryRecord]:
        """Reset state (optional) and retain curated starter threats + approved hospital routines."""
        if reset_first:
            self.storage.reset_runtime_tables(clear_custom_alerts=False)
            self.memory.reset_bank(rotate_bank_id=True)

        seeded_records: List[RetainedMemoryRecord] = []
        for alert in self.storage.list_alerts():
            if alert.demo_role in {"seed_threat", "seed_fp"}:
                verdict = (
                    Verdict.CONFIRMED_THREAT
                    if alert.demo_role == "seed_threat"
                    else Verdict.CONFIRMED_FALSE_POSITIVE
                )
                note = SEED_ANALYST_NOTES.get(alert.id, "")
                _, record = self.submit_verdict(
                    alert_id=alert.id,
                    verdict=verdict,
                    analyst_note=note,
                    reviewed_by="soc.lead.seed",
                )
                seeded_records.append(record)
        return seeded_records

    def reset_memory_only(self) -> str:
        """Clear runtime investigations, verdicts, and rotate to a fresh empty Hindsight bank."""
        self.storage.reset_runtime_tables(clear_custom_alerts=False)
        return self.memory.reset_bank(rotate_bank_id=True)

    def add_custom_alert(
        self,
        title: str,
        surface: SecuritySurface,
        raw_event: str,
        account_id: str = "",
        user_role: str = "",
        department: str = "",
        target_department: str = "",
        app_id: str = "",
        source_ip: str = "",
        external_domain: str = "",
        patient_cohort: str = "",
        record_count: int = 1,
        timestamp: Optional[str] = None,
    ) -> SecurityAlert:
        existing_ids = {a.id for a in self.storage.list_alerts()}
        idx = 101
        while f"INC-{idx}" in existing_ids:
            idx += 1
        alert_id = f"INC-{idx}"

        alert = SecurityAlert(
            id=alert_id,
            timestamp=timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            title=title.strip(),
            surface=surface,
            raw_event=raw_event.strip(),
            entities=AlertEntities(
                account_id=account_id.strip(),
                user_role=user_role.strip(),
                department=department.strip(),
                target_department=target_department.strip(),
                app_id=app_id.strip(),
                source_ip=source_ip.strip(),
                external_domain=external_domain.strip(),
                patient_cohort=patient_cohort.strip(),
                record_count=max(0, int(record_count)),
            ),
            ground_truth_label=Verdict.UNREVIEWED,
            demo_role="custom",
            tags=["custom-alert"],
            is_custom=True,
        )
        self.storage.save_alert(alert)
        return alert

    def recall_inspector(self, query: str, top_k: int = 6) -> Tuple[List[RecalledMemory], str]:
        return self.memory.recall_by_query(query=query, top_k=top_k)

    def reflect_patterns(self, custom_query: Optional[str] = None) -> Tuple[str, str]:
        return self.memory.reflect_hospital_patterns(query=custom_query)

    def list_retained_memories(self) -> List[RetainedMemoryRecord]:
        return self.storage.list_retained_memories(self.memory.bank_id)

    def list_recent_investigations(self, limit: int = 200) -> List[InvestigationResult]:
        return self.storage.list_investigations(limit=limit)
