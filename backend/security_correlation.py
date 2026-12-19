"""4-surface cross-surface incident correlation, adaptive recall budgeting, and observability.

Architectural rationale:
  1. Cross-surface correlation connects observable activity across ThreatMind Health's four
     monitored surfaces (`CHATBOT_AI`, `EHR_DB`, `IAM`, `OUTBOUND_API`) strictly within a
     retrospective time window (`event.timestamp <= target.timestamp`) so future events can
     NEVER leak into an investigation.
  2. Correlation is strictly an investigative signal, NEVER proof of compromise. Every report
     includes explicit alternative benign explanations (e.g., legitimate shift transition,
     authorized network roaming, routine departmental rounds) alongside analyst verification steps.
  3. Adaptive recall budgeting avoids wasting Hindsight Cloud calls and latency on greetings or
     pure live database lookups (`budget="none"`), using `low`/`mid` for workflow continuity and
     reserving `high` for complex multi-surface or weak-evidence SOC investigations.
  4. Request-scoped observability tracks latency, provider errors, cache hits, unauthorized access
     blocks, and DLP interventions using strictly non-PHI telemetry fields.
"""
from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.schemas import Alert


# ── Adaptive Recall Budget Policy ─────────────────────────────
@dataclass(frozen=True)
class RecallBudgetDecision:
    """Explicit Hindsight recall budget and token/result limits for a single request."""

    budget: str  # "none" | "low" | "mid" | "high"
    use_cloud_recall: bool
    max_tokens: int
    top_k: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "budget": self.budget,
            "use_cloud_recall": self.use_cloud_recall,
            "max_tokens": self.max_tokens,
            "top_k": self.top_k,
            "reason": self.reason,
        }


def select_adaptive_recall_budget(
    *,
    intent: str,
    role: str,
    use_external_ai: bool = True,
    multi_surface_count: int = 1,
    has_weak_evidence: bool = False,
    explicit_deep: bool = False,
) -> RecallBudgetDecision:
    """Select an adaptive Hindsight recall budget instead of paying `high` cost on every query.

    Policy invariants:
      - Greetings and pure live database lookups (`inventory`, `appointment`, `reception_schedule`)
        skip cloud recall (`budget="none"`) because SQLite is authoritative and cloud recall
        adds latency without value.
      - Routine clinical/workflow continuity uses `low` (512 tokens, top_k=3).
      - Multi-document/surgical preparation or standard SOC triage uses `mid` (1024 tokens, top_k=5).
      - Only multi-surface anomalies (`>= 2` surfaces), explicit deep analyst requests, or weak
        local evidence escalate to `high` (2048 tokens, top_k=8).
    """
    low_intent = str(intent or "").strip().lower()
    role_up = str(role or "").strip().upper()

    if not use_external_ai:
        return RecallBudgetDecision(
            budget="none",
            use_cloud_recall=False,
            max_tokens=0,
            top_k=4,
            reason="External AI disabled; using local RBAC-verified SQLite memory only.",
        )

    if low_intent in {"greeting", "inventory", "appointment", "reception_schedule"}:
        return RecallBudgetDecision(
            budget="none",
            use_cloud_recall=False,
            max_tokens=0,
            top_k=3,
            reason=f"Intent '{low_intent}' is served authoritatively by live SQLite without cloud recall.",
        )

    if role_up == "ADMIN" and low_intent == "soc_investigation":
        if explicit_deep or multi_surface_count >= 2 or has_weak_evidence:
            return RecallBudgetDecision(
                budget="high",
                use_cloud_recall=True,
                max_tokens=2048,
                top_k=8,
                reason="Escalated to high recall due to multi-surface correlation, weak evidence, or analyst request.",
            )
        return RecallBudgetDecision(
            budget="mid",
            use_cloud_recall=True,
            max_tokens=1024,
            top_k=5,
            reason="Standard SOC investigation uses balanced mid recall budget.",
        )

    if low_intent in {"surgery_procedure", "visit_history", "diagnostics", "pharmacy"}:
        return RecallBudgetDecision(
            budget="mid",
            use_cloud_recall=True,
            max_tokens=768,
            top_k=4,
            reason=f"Workflow continuity for '{low_intent}' uses bounded mid recall.",
        )

    return RecallBudgetDecision(
        budget="low",
        use_cloud_recall=True,
        max_tokens=512,
        top_k=3,
        reason=f"Routine assistant request '{low_intent}' uses low recall budget.",
    )


# ── 4-Surface Cross-Surface Security Correlation ───────────────
def _parse_ts(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    s = str(val or "").strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _alert_to_dict(item: Alert | dict[str, Any]) -> dict[str, Any]:
    if isinstance(item, Alert):
        return item.model_dump(mode="json")
    return dict(item)


def correlate_cross_surface_events(
    target_alert: Alert | dict[str, Any],
    all_alerts: list[Alert | dict[str, Any]],
    *,
    window_hours: int = 24,
    max_related: int = 20,
) -> dict[str, Any]:
    """Correlate observable events across CHATBOT_AI, EHR_DB, IAM, and OUTBOUND_API.

    Strict temporal invariant: ONLY events with `event.timestamp <= target.timestamp` within
    `window_hours` are included, preventing retrospective future leakage.
    """
    target = _alert_to_dict(target_alert)
    target_id = str(target.get("alert_id") or "")
    target_ts = _parse_ts(target.get("timestamp"))
    window_start = target_ts - timedelta(hours=max(1, int(window_hours)))
    target_meta = target.get("metadata") or {}

    target_account = str(target.get("account") or "").strip().lower()
    target_ip = str(target.get("source_ip") or "").strip().lower()
    target_session = str(target_meta.get("session_ref") or "").strip().lower()
    target_dept = str(target_meta.get("department") or "").strip().lower()
    target_surface = str(target.get("surface") or "")

    related: list[dict[str, Any]] = []
    surfaces_seen: set[str] = {target_surface} if target_surface else set()
    shared_entities: set[str] = set()
    observed_deviations: list[str] = []
    evidence_refs: list[str] = [target_id] if target_id else []

    for raw in all_alerts:
        ev = _alert_to_dict(raw)
        eid = str(ev.get("alert_id") or "")
        if not eid or eid == target_id:
            continue
        ev_ts = _parse_ts(ev.get("timestamp"))
        # Enforce strict retrospective boundary (no future events!)
        if ev_ts > target_ts or ev_ts < window_start:
            continue

        ev_meta = ev.get("metadata") or {}
        ev_account = str(ev.get("account") or "").strip().lower()
        ev_ip = str(ev.get("source_ip") or "").strip().lower()
        ev_session = str(ev_meta.get("session_ref") or "").strip().lower()
        ev_dept = str(ev_meta.get("department") or "").strip().lower()
        ev_surface = str(ev.get("surface") or "")

        reasons: list[str] = []
        if target_account and ev_account == target_account:
            reasons.append("same_account")
            shared_entities.add(f"account:{target_account}")
        if target_session and ev_session == target_session:
            reasons.append("same_session")
            shared_entities.add(f"session:{target_session[:10]}")
        if target_ip and ev_ip == target_ip:
            reasons.append("same_source_ip")
            shared_entities.add(f"ip:{target_ip}")
        # Department-only match only counts when the other event is also denied/suspicious
        ev_outcome = str(ev_meta.get("outcome") or "").lower()
        if not reasons and target_dept and ev_dept == target_dept and ev_outcome in {"denied", "flagged_injection", "blocked"}:
            reasons.append("same_department_suspicious_activity")
            shared_entities.add(f"department:{target_dept}")

        if not reasons:
            continue

        delta_minutes = round((target_ts - ev_ts).total_seconds() / 60.0, 1)
        surfaces_seen.add(ev_surface)
        evidence_refs.append(eid)
        related.append(
            {
                "alert_id": eid,
                "timestamp": ev_ts.isoformat(),
                "surface": ev_surface,
                "event_type": ev_meta.get("event_type", ""),
                "outcome": ev_meta.get("outcome", ""),
                "minutes_before_target": delta_minutes,
                "link_reasons": reasons,
                "indicator_tags": list(ev_meta.get("indicator_tags") or []),
            }
        )

    # Sort chronologically oldest-first to form a clear timeline
    related.sort(key=lambda r: r["timestamp"])
    related = related[-max_related:]

    # Identify meaningful multi-surface patterns (factual observations, never verdicts)
    denied_count = sum(1 for r in related if str(r.get("outcome")).lower() in {"denied", "flagged_injection", "blocked"})
    if len(surfaces_seen) >= 2:
        observed_deviations.append(
            f"Correlated activity spans {len(surfaces_seen)} hospital surfaces ({', '.join(sorted(surfaces_seen))}) within {window_hours}h."
        )
    if "CHATBOT_AI" in surfaces_seen and "EHR_DB" in surfaces_seen:
        observed_deviations.append(
            "Both clinical chatbot activity and direct EHR/FHIR chart access occurred for linked entities in the same window."
        )
    if "IAM" in surfaces_seen and ("EHR_DB" in surfaces_seen or "OUTBOUND_API" in surfaces_seen):
        observed_deviations.append(
            "Identity/authentication or break-glass events preceded chart access or outbound API activity."
        )
    if denied_count >= 2:
        observed_deviations.append(
            f"{denied_count} prior denied/flagged events observed for linked entities before target alert."
        )

    time_span_minutes = (
        round((target_ts - _parse_ts(related[0]["timestamp"])).total_seconds() / 60.0, 1)
        if related
        else 0.0
    )

    alternative_explanations = [
        "Clinician or staff member may have switched workstations, VPNs, or hospital Wi-Fi networks during a legitimate shift.",
        "Repeated access denials can result from stale UI bookmarks or recently updated patient assignments rather than malicious intent.",
        "Multi-surface activity (login + chart review + chatbot lookup) is also common during routine rounds or urgent handovers.",
    ]

    verification_steps = [
        "Verify whether the account's current shift schedule and department assignment explain the cross-surface sequence.",
        "Inspect deterministic rule flags and prior analyst verdicts before taking any containment action.",
        "Confirm directly with the user or department supervisor via an out-of-band channel if unauthorized probing is suspected.",
    ]

    return {
        "target_alert_id": target_id,
        "window_hours": window_hours,
        "surfaces_involved": sorted(surfaces_seen),
        "cross_surface_detected": len(surfaces_seen) >= 2,
        "related_count": len(related),
        "related_events": related,
        "shared_entities": sorted(shared_entities),
        "time_span_minutes": time_span_minutes,
        "observed_deviations": observed_deviations,
        "alternative_explanations": alternative_explanations,
        "evidence_references": evidence_refs[: max_related + 1],
        "recommended_analyst_verification": verification_steps,
        "advisory_note": "Cross-surface correlation highlights linked evidence for human triage; it does not prove compromise.",
    }


# ── Non-PHI Backend Observability Registry ────────────────────
class ObservabilityRegistry:
    """Thread-safe in-memory observability counters + recent trace summaries (zero raw PHI)."""

    def __init__(self, *, max_traces: int = 200) -> None:
        self._lock = threading.Lock()
        self._traces: deque[dict[str, Any]] = deque(maxlen=max_traces)
        self._counters: dict[str, int] = {
            "requests_total": 0,
            "groq_calls_total": 0,
            "groq_errors_total": 0,
            "hindsight_calls_total": 0,
            "hindsight_errors_total": 0,
            "cache_hits_total": 0,
            "cache_misses_total": 0,
            "db_queries_total": 0,
            "unauthorized_blocks_total": 0,
            "dlp_redactions_total": 0,
            "grounding_notices_total": 0,
            "provider_fallbacks_total": 0,
            "privacy_gate_blocks_total": 0,
            "input_tokens_total": 0,
            "output_tokens_total": 0,
        }
        self._latency_sum_ms: float = 0.0

    def record_trace(
        self,
        *,
        request_id: str,
        role: str,
        scope: str,
        execution_path: str,
        latency_ms: float,
        db_queries: int = 0,
        groq_calls: int = 0,
        groq_error: bool = False,
        hindsight_calls: int = 0,
        hindsight_error: bool = False,
        cache_hit: bool = False,
        unauthorized_block: bool = False,
        dlp_triggered: bool = False,
        grounding_notice: bool = False,
        provider_fallback: bool = False,
        privacy_gate_blocked: bool = False,
        input_tokens: int = 0,
        output_tokens: int = 0,
        recall_budget: str = "none",
    ) -> None:
        """Record strictly non-PHI operational telemetry for a single request."""
        with self._lock:
            self._counters["requests_total"] += 1
            self._counters["groq_calls_total"] += max(0, int(groq_calls))
            self._counters["groq_errors_total"] += 1 if groq_error else 0
            self._counters["hindsight_calls_total"] += max(0, int(hindsight_calls))
            self._counters["hindsight_errors_total"] += 1 if hindsight_error else 0
            self._counters["cache_hits_total"] += 1 if cache_hit else 0
            self._counters["cache_misses_total"] += 0 if cache_hit else (1 if hindsight_calls > 0 else 0)
            self._counters["db_queries_total"] += max(0, int(db_queries))
            self._counters["unauthorized_blocks_total"] += 1 if unauthorized_block else 0
            self._counters["dlp_redactions_total"] += 1 if dlp_triggered else 0
            self._counters["grounding_notices_total"] += 1 if grounding_notice else 0
            self._counters["provider_fallbacks_total"] += 1 if provider_fallback else 0
            self._counters["privacy_gate_blocks_total"] += 1 if privacy_gate_blocked else 0
            self._counters["input_tokens_total"] += max(0, int(input_tokens))
            self._counters["output_tokens_total"] += max(0, int(output_tokens))
            self._latency_sum_ms += max(0.0, float(latency_ms))
            self._traces.append(
                {
                    "request_id": request_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "role": role,
                    "scope": scope,
                    "execution_path": execution_path,
                    "latency_ms": round(float(latency_ms), 2),
                    "db_queries": db_queries,
                    "groq_calls": groq_calls,
                    "hindsight_calls": hindsight_calls,
                    "cache_hit": cache_hit,
                    "recall_budget": recall_budget,
                    "unauthorized_block": unauthorized_block,
                    "dlp_triggered": dlp_triggered,
                    "provider_fallback": provider_fallback,
                }
            )

    def snapshot(self) -> dict[str, Any]:
        """Return aggregated non-PHI health & efficiency telemetry for Security ADMINs."""
        with self._lock:
            total = self._counters["requests_total"]
            avg_ms = round(self._latency_sum_ms / total, 2) if total else 0.0
            hits = self._counters["cache_hits_total"]
            misses = self._counters["cache_misses_total"]
            cache_rate = round(hits / (hits + misses), 3) if (hits + misses) else 0.0
            return {
                "counters": dict(self._counters),
                "avg_latency_ms": avg_ms,
                "cache_hit_rate": cache_rate,
                "recent_traces": list(self._traces)[-25:],
            }


# Process-wide non-PHI observability registry
OBSERVABILITY = ObservabilityRegistry()
