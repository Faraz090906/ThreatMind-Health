"""Central orchestration service for ThreatMind Health.

Coordinates deterministic rules (`rules.py`), SQLite persistence (`storage.py`),
dual-mode advisory AI investigation (`agent.py`), and Hindsight cognitive memory
(`memory.py`) using the shared Pydantic contracts in `schemas.py`.

All public methods return clean, JSON-serializable structures suitable for FastAPI
endpoints and frontend consumption. Every investigation is strictly advisory:
this service never auto-resolves, suppresses, or enforces actions on alerts.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import ValidationError

from agent import ThreatMindAgent, compare_investigations
from memory import ThreatMindMemory
from backend.rules import run_deterministic_checks
from backend.schemas import (
    Alert,
    AlertStatus,
    AnalystVerdict,
    DualInvestigationResult,
    InvestigationMode,
    InvestigationReport,
    RecalledMemory,
    RiskLevel,
    RuleFlags,
    Surface,
    VerdictType,
    utc_now,
)
from backend.storage import DEFAULT_DB_PATH, Storage

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INCIDENTS_PATH = PROJECT_ROOT / "data" / "incidents.json"
RECALL_BUDGET_TOKENS = {"low": 700, "mid": 1800, "high": 3000}


# ─────────────────────────────────────────────────────────────
# Service-level exceptions (easy for FastAPI exception handlers)
# ─────────────────────────────────────────────────────────────
class ServiceError(Exception):
    """Base exception for ThreatMindService errors."""


class AlertNotFoundError(ServiceError, LookupError):
    """Raised when a requested alert_id does not exist in storage."""


class InvalidAlertError(ServiceError, ValueError):
    """Raised when an incoming alert, mode, or verdict payload is invalid."""


class StorageOperationError(ServiceError, RuntimeError):
    """Raised when a required storage persistence operation fails."""


# ─────────────────────────────────────────────────────────────
# Internal normalization helpers
# ─────────────────────────────────────────────────────────────
def _normalize_mode(mode: Optional[InvestigationMode | str]) -> Optional[InvestigationMode]:
    """Normalize an optional mode to InvestigationMode, or None for dual mode."""
    if mode is None:
        return None
    if isinstance(mode, InvestigationMode):
        return mode
    cleaned = str(mode).strip().upper().replace(" ", "_").replace("-", "_")
    if cleaned in {"", "DUAL", "BOTH"}:
        return None
    try:
        return InvestigationMode(cleaned)
    except ValueError as exc:
        raise InvalidAlertError(
            f"Invalid investigation mode '{mode}'. Expected 'STATELESS', 'HINDSIGHT', or 'DUAL'."
        ) from exc


def _normalize_surface(surface: Optional[Surface | str]) -> Optional[Surface]:
    if surface is None or (isinstance(surface, str) and not surface.strip()):
        return None
    if isinstance(surface, Surface):
        return surface
    cleaned = str(surface).strip().upper().replace(" ", "_").replace("-", "_")
    try:
        return Surface(cleaned)
    except ValueError as exc:
        raise InvalidAlertError(
            f"Invalid surface '{surface}'. Expected one of {[s.value for s in Surface]}."
        ) from exc


def _normalize_status(status: Optional[AlertStatus | str]) -> Optional[AlertStatus]:
    if status is None or (isinstance(status, str) and not status.strip()):
        return None
    if isinstance(status, AlertStatus):
        return status
    cleaned = str(status).strip().upper().replace(" ", "_").replace("-", "_")
    try:
        return AlertStatus(cleaned)
    except ValueError as exc:
        raise InvalidAlertError(
            f"Invalid alert status '{status}'. Expected one of {[s.value for s in AlertStatus]}."
        ) from exc


def _normalize_verdict(verdict: VerdictType | str) -> VerdictType:
    if isinstance(verdict, VerdictType):
        return verdict
    cleaned = str(verdict).strip().upper().replace(" ", "_").replace("-", "_")
    try:
        return VerdictType(cleaned)
    except ValueError as exc:
        raise InvalidAlertError(
            f"Invalid verdict '{verdict}'. Expected one of {[v.value for v in VerdictType]}."
        ) from exc


def _serialize_alert(
    alert: Alert,
    *,
    status: Optional[AlertStatus] = None,
    reports: Optional[Dict[InvestigationMode, InvestigationReport]] = None,
    verdict: Optional[AnalystVerdict] = None,
) -> Dict[str, Any]:
    """Return a clean JSON-serializable alert view for API/UI consumers."""
    data = alert.model_dump(mode="json")
    data["status"] = (status or AlertStatus.PENDING).value
    rep_map = reports or {}
    stateless_rep = rep_map.get(InvestigationMode.STATELESS)
    hindsight_rep = rep_map.get(InvestigationMode.HINDSIGHT)
    data["has_stateless_report"] = stateless_rep is not None
    data["has_hindsight_report"] = hindsight_rep is not None
    data["stateless_risk"] = stateless_rep.risk_level.value if stateless_rep else None
    data["hindsight_risk"] = hindsight_rep.risk_level.value if hindsight_rep else None
    data["verdict"] = verdict.model_dump(mode="json") if verdict is not None else None
    return data


def _serialize_rule_flags(flags: RuleFlags) -> Dict[str, Any]:
    data = flags.model_dump(mode="json")
    data["triggered"] = flags.triggered
    data["any_triggered"] = flags.any_triggered
    return data


# ─────────────────────────────────────────────────────────────
# Central Service
# ─────────────────────────────────────────────────────────────
class ThreatMindService:
    """Central coordinator for storage, deterministic rules, AI agent, and Hindsight memory."""

    def __init__(
        self,
        storage: Optional[Storage] = None,
        agent: Optional[ThreatMindAgent] = None,
        memory: Optional[ThreatMindMemory] = None,
        *,
        db_path: str | Path = DEFAULT_DB_PATH,
        groq_api_key: Optional[str] = None,
        groq_model: Optional[str] = None,
        groq_fallback_model: Optional[str] = None,
        hindsight_api_key: Optional[str] = None,
        hindsight_base_url: Optional[str] = None,
        hindsight_bank_id: Optional[str] = None,
    ) -> None:
        self._startup_warnings: List[str] = []
        self.storage = storage or Storage(db_path=db_path)
        if storage is None and not self.storage.list_alerts():
            incidents_path = Path(__file__).resolve().parent.parent / "data" / "incidents.json"
            if incidents_path.exists():
                self.storage.seed_from_json(incidents_path)
        self.agent = agent or ThreatMindAgent(
            api_key=groq_api_key,
            model=groq_model,
            fallback_model=groq_fallback_model,
        )
        self.memory = memory or ThreatMindMemory(
            storage=self.storage,
            api_key=hindsight_api_key,
            base_url=hindsight_base_url,
            bank_id=hindsight_bank_id,
        )

        # Auto-load demo alerts from data/incidents.json into a fresh SQLite database.
        # Skip auto-loading when a caller explicitly injects an in-memory Storage instance
        # (e.g., isolated unit tests that assert exact alert counts).
        injected_in_memory = (
            storage is not None and str(getattr(storage, "db_path", "")) == ":memory:"
        )
        if not injected_in_memory:
            self._ensure_demo_alerts_loaded()

    def _record_startup_warning(self, message: str) -> None:
        logger.warning(message)
        self._startup_warnings.append(message)

    def _ensure_demo_alerts_loaded(self, json_path: Optional[str | Path] = None) -> int:
        """Load demo alerts from data/incidents.json into SQLite if no alerts exist yet."""
        try:
            existing_count = int(self.storage.get_counts().get("alerts", 0))
        except (sqlite3.Error, OSError) as exc:
            self._record_startup_warning(
                f"Could not check existing alert count in SQLite before loading demo alerts: {exc}"
            )
            return 0

        if existing_count > 0:
            return 0

        target_path = Path(json_path) if json_path is not None else DEFAULT_INCIDENTS_PATH
        if not target_path.exists() or not target_path.is_file():
            self._record_startup_warning(
                f"Demo alerts file not found at '{target_path}'; starting with an empty alert queue."
            )
            return 0

        try:
            raw_text = target_path.read_text(encoding="utf-8")
            raw_payload = json.loads(raw_text)
        except OSError as exc:
            self._record_startup_warning(
                f"Could not read demo alerts file '{target_path}': {exc}"
            )
            return 0
        except json.JSONDecodeError as exc:
            self._record_startup_warning(
                f"Malformed JSON in demo alerts file '{target_path}': {exc}"
            )
            return 0

        raw_items: Optional[List[Any]] = None
        if isinstance(raw_payload, list):
            raw_items = raw_payload
        elif isinstance(raw_payload, dict):
            for key in ("alerts", "incidents"):
                candidate = raw_payload.get(key)
                if isinstance(candidate, list):
                    raw_items = candidate
                    break

        if raw_items is None:
            self._record_startup_warning(
                f"Unexpected JSON structure in '{target_path}': expected a list of alert objects "
                "or an object containing an 'alerts'/'incidents' list."
            )
            return 0

        alerts: List[Alert] = []
        seen_ids: set[str] = set()
        invalid_count = 0
        first_error = ""

        for idx, item in enumerate(raw_items):
            if not isinstance(item, dict):
                invalid_count += 1
                if not first_error:
                    first_error = f"entry {idx} is {type(item).__name__}, expected object"
                continue
            try:
                parsed = Alert.model_validate(item)
            except ValidationError as exc:
                invalid_count += 1
                if not first_error:
                    first_error = f"entry {idx}: {exc.errors()[0].get('msg', str(exc))}"
                continue
            if parsed.alert_id in seen_ids:
                continue
            seen_ids.add(parsed.alert_id)
            alerts.append(parsed)

        if invalid_count > 0:
            self._record_startup_warning(
                f"Skipped {invalid_count} malformed alert record(s) while loading '{target_path}' "
                f"({first_error})."
            )

        if not alerts:
            if not raw_items:
                self._record_startup_warning(
                    f"Demo alerts file '{target_path}' contained no alert records."
                )
            return 0

        try:
            saved_count = self.storage.save_alerts(alerts)
            self.storage.set_demo_state("seeded_at", utc_now().isoformat())
            self.storage.set_demo_state("seed_source", str(target_path))
            return saved_count
        except (sqlite3.Error, OSError) as exc:
            self._record_startup_warning(
                f"Failed to persist demo alerts from '{target_path}' into SQLite: {exc}"
            )
            return 0

    def close(self) -> None:
        """Close underlying memory and storage resources cleanly, reporting any cleanup errors."""
        cleanup_errors: List[str] = []
        try:
            self.memory.close()
        except Exception as exc:
            cleanup_errors.append(f"memory.close() failed ({type(exc).__name__}): {exc}")
        try:
            self.storage.close()
        except Exception as exc:
            cleanup_errors.append(f"storage.close() failed ({type(exc).__name__}): {exc}")
        if cleanup_errors:
            raise ServiceError("Service cleanup failed: " + " | ".join(cleanup_errors))

    def __enter__(self) -> "ThreatMindService":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ─────────────────────────────────────────────────────────
    # Internal helpers
    # ─────────────────────────────────────────────────────────
    def _resolve_alert(self, alert_or_id: str | Alert | Dict[str, Any]) -> Tuple[Alert, bool]:
        """Resolve an alert_id, Alert, or raw dict into (Alert, is_new_payload)."""
        if isinstance(alert_or_id, Alert):
            return alert_or_id, True

        if isinstance(alert_or_id, dict):
            try:
                return Alert.model_validate(alert_or_id), True
            except ValidationError as exc:
                raise InvalidAlertError(f"Invalid alert payload: {exc}") from exc

        if isinstance(alert_or_id, str):
            alert_id = alert_or_id.strip()
            if not alert_id:
                raise InvalidAlertError("alert_id cannot be empty.")
            try:
                found = self.storage.get_alert(alert_id)
            except (sqlite3.Error, OSError) as exc:
                raise StorageOperationError(f"Failed to load alert '{alert_id}': {exc}") from exc
            if found is None:
                raise AlertNotFoundError(f"Alert '{alert_id}' was not found.")
            return found, False

        raise InvalidAlertError(
            f"Unsupported alert argument type '{type(alert_or_id).__name__}'. "
            "Expected alert_id (str), Alert, or dict."
        )

    def _safe_load_history(self, alert: Alert, warnings: List[str]) -> List[Alert]:
        """Fetch prior historical alerts (excluding current/future alerts), sorted newest-first."""
        try:
            all_alerts = self.storage.list_alerts()
        except (sqlite3.Error, OSError) as exc:
            warnings.append(f"Historical alerts unavailable from storage: {exc}")
            return []
        prior = [
            a
            for a in all_alerts
            if a.alert_id != alert.alert_id and a.timestamp <= alert.timestamp
        ]
        prior.sort(key=lambda a: (a.timestamp, a.alert_id), reverse=True)
        return prior

    def _should_persist_report(
        self,
        alert_id: str,
        report: Optional[InvestigationReport],
        warnings: List[str],
    ) -> bool:
        """Avoid overwriting an existing successful report with a failed/fallback report."""
        if report is None:
            return False
        if not report.error:
            return True
        try:
            existing = self.storage.get_report(alert_id, report.mode)
        except (sqlite3.Error, OSError) as exc:
            warnings.append(
                f"Skipped persisting failed {report.mode.value} report because existing "
                f"report could not be checked in storage: {exc}"
            )
            return False
        if existing is not None and not existing.error:
            warnings.append(
                f"Preserved existing successful {report.mode.value} report instead of "
                f"overwriting with failed result."
            )
            return False
        return True

    def _safe_recall_context(
        self,
        alert: Alert,
        top_k: int,
        include_reflection: bool,
        warnings: List[str],
        recall_budget: Optional[str] = None,
    ) -> Tuple[
        List[RecalledMemory],
        str,
        bool,
        List[Dict[str, Any]],
        List[Dict[str, Any]],
        str,
        Dict[str, Any],
    ]:
        """Recall memories, explanations, behavioural comparisons, and optional reflection."""
        recalled_memories: List[RecalledMemory] = []
        memory_backend = "unavailable"
        memory_is_live = False
        recall_explanations: List[Dict[str, Any]] = []
        workflow_comparisons: List[Dict[str, Any]] = []
        reflection_text = ""
        reflection_info: Dict[str, Any] = {
            "text": "",
            "backend": "unavailable",
            "is_cloud_reflection": False,
            "based_on_memories": [],
            "based_on_directives": [],
            "error": "",
        }

        try:
            chosen_budget = (recall_budget or ("high" if include_reflection else "mid")).strip().lower()
            if chosen_budget not in RECALL_BUDGET_TOKENS:
                chosen_budget = "high" if include_reflection else "mid"
            recalled_memories, memory_backend = self.memory.recall_related(
                alert,
                top_k=top_k,
                budget=chosen_budget,
                split_by_verdict=True,
            )
            memory_is_live = memory_backend == "hindsight_cloud"
            if memory_backend == "local_fallback":
                warnings.append(
                    "Hindsight Cloud unavailable or unconfigured; memory recall used local_fallback."
                )
            elif memory_backend == "hindsight_cloud_mirror":
                warnings.append(
                    "Hindsight Cloud returned no matches; recall fell back to local mirror records."
                )
        except Exception as exc:
            memory_backend = "unavailable"
            memory_is_live = False
            recalled_memories = []
            warnings.append(f"Memory recall failed ({type(exc).__name__}): {exc}")

        if recalled_memories:
            try:
                recall_explanations = self.memory.explain_recall(alert, recalled_memories)
            except Exception as exc:
                warnings.append(f"Recall explanation failed ({type(exc).__name__}): {exc}")
                recall_explanations = []

            try:
                workflow_comparisons = self.memory.compare_workflow_behavior(alert, recalled_memories)
            except Exception as exc:
                warnings.append(f"Behavioural comparison failed ({type(exc).__name__}): {exc}")
                workflow_comparisons = []

        should_reflect = bool(include_reflection or (memory_is_live and recalled_memories))
        if should_reflect and getattr(self.memory, "client", None) is not None:
            try:
                reflection_info = self.memory.reflect_with_provenance(use_cache=True)
                if reflection_info.get("is_cloud_reflection"):
                    reflection_text = str(reflection_info.get("text") or "")
                elif reflection_info.get("error"):
                    warnings.append(f"Hindsight reflection unavailable: {reflection_info['error']}")
            except Exception as exc:
                reflection_info["error"] = f"{type(exc).__name__}: {exc}"
                warnings.append(f"Hindsight reflection failed ({type(exc).__name__}): {exc}")
        elif include_reflection:
            reflection_info["error"] = (
                "Hindsight Cloud not configured; reflection requires live Hindsight Cloud."
            )

        return (
            recalled_memories,
            memory_backend,
            memory_is_live,
            recall_explanations,
            workflow_comparisons,
            reflection_text,
            reflection_info,
        )

    def _backend_meta_key(self, alert_id: str) -> str:
        return f"investigation_memory_backend:{alert_id}"

    def _stateless_flags_meta_key(self, alert_id: str) -> str:
        return f"investigation_stateless_rule_flags:{alert_id}"

    # ─────────────────────────────────────────────────────────
    # Alert ingestion & retrieval
    # ─────────────────────────────────────────────────────────
    def save_alert(self, alert: Alert | Dict[str, Any]) -> Dict[str, Any]:
        """Validate and persist an alert, returning its serialized view."""
        resolved, _ = self._resolve_alert(alert)
        try:
            self.storage.save_alert(resolved)
            status = self.storage.get_alert_status(resolved.alert_id)
            reports = self.storage.get_reports_for_alert(resolved.alert_id)
            verdict = self.storage.get_verdict(resolved.alert_id)
        except (sqlite3.Error, OSError) as exc:
            raise StorageOperationError(f"Failed to save alert '{resolved.alert_id}': {exc}") from exc
        return _serialize_alert(resolved, status=status, reports=reports, verdict=verdict)

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single alert by ID with status, report availability, and verdict."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise InvalidAlertError("alert_id must be a non-empty string.")
        clean_id = alert_id.strip()
        try:
            alert = self.storage.get_alert(clean_id)
            if alert is None:
                return None
            status = self.storage.get_alert_status(clean_id)
            reports = self.storage.get_reports_for_alert(clean_id)
            verdict = self.storage.get_verdict(clean_id)
        except (sqlite3.Error, OSError) as exc:
            raise StorageOperationError(f"Failed to read alert '{clean_id}': {exc}") from exc
        return _serialize_alert(alert, status=status, reports=reports, verdict=verdict)

    def list_alerts(
        self,
        surface: Optional[Surface | str] = None,
        status: Optional[AlertStatus | str] = None,
    ) -> List[Dict[str, Any]]:
        """List alerts chronologically with optional surface/status filters."""
        norm_surface = _normalize_surface(surface)
        norm_status = _normalize_status(status)
        try:
            alerts = self.storage.list_alerts(surface=norm_surface, status=norm_status)
            verdicts_by_id = {v.alert_id: v for v in self.storage.list_verdicts()}
            reports_by_alert: Dict[str, Dict[InvestigationMode, InvestigationReport]] = {}
            for rep in self.storage.list_reports():
                reports_by_alert.setdefault(rep.alert_id, {})[rep.mode] = rep

            results: List[Dict[str, Any]] = []
            for alert in alerts:
                alert_status = self.storage.get_alert_status(alert.alert_id)
                results.append(
                    _serialize_alert(
                        alert,
                        status=alert_status,
                        reports=reports_by_alert.get(alert.alert_id),
                        verdict=verdicts_by_id.get(alert.alert_id),
                    )
                )
            return results
        except (sqlite3.Error, OSError) as exc:
            raise StorageOperationError(f"Failed to list alerts: {exc}") from exc

    def triage_alert(self, alert_or_id: str | Alert | Dict[str, Any]) -> Dict[str, Any]:
        """Fast deterministic pre-investigation triage gate (0 Groq calls, 0 Hindsight calls).

        Determines whether observable security rules fired so routine benign events do not
        burn external LLM/memory quotas at 1,000+ user scale. Analysts can always override.
        """
        alert, _ = self._resolve_alert(alert_or_id)
        warnings: List[str] = []
        history = self._safe_load_history(alert, warnings)
        flags = run_deterministic_checks(alert, history=history)
        return {
            "alert_id": alert.alert_id,
            "should_investigate": flags.any_triggered,
            "triggered_rules": flags.triggered,
            "rule_flags": _serialize_rule_flags(flags),
            "manual_override_available": True,
            "reason": (
                f"Deterministic rule(s) triggered: {', '.join(flags.triggered)}"
                if flags.any_triggered
                else "No deterministic security rules triggered; skipped LLM/Hindsight unless analyst overrides."
            ),
        }

    # ─────────────────────────────────────────────────────────
    # Investigation orchestration (STATELESS, HINDSIGHT, DUAL)
    # ─────────────────────────────────────────────────────────
    def investigate_alert(
        self,
        alert_or_id: str | Alert | Dict[str, Any],
        mode: Optional[InvestigationMode | str] = None,
        *,
        top_k: int = 6,
        include_reflection: bool = True,
        recall_budget: Optional[str] = None,
        persist: bool = True,
        auto_triage: bool = False,
    ) -> Dict[str, Any]:
        """Run deterministic checks and AI investigation(s) on an alert.

        When `auto_triage=True` and zero deterministic rules trigger, skips Groq and Hindsight
        calls cleanly while preserving manual analyst override (`auto_triage=False`).

        When `mode` is None (default) or "DUAL":
          - Runs STATELESS without historical context.
          - Recalls memories, explanations, behavioural comparisons, and optional reflection.
          - Runs HINDSIGHT with recalled context.
          - Compares both reports and persists the full DualInvestigationResult.

        When `mode` is "STATELESS" or "HINDSIGHT":
          - Runs only the requested mode and persists its InvestigationReport.
        """
        resolved_mode = _normalize_mode(mode)
        alert, is_new_payload = self._resolve_alert(alert_or_id)
        warnings: List[str] = []
        errors: Dict[str, str] = {}

        if auto_triage:
            triage = self.triage_alert(alert)
            if not triage["should_investigate"]:
                return {
                    "alert_id": alert.alert_id,
                    "mode": "TRIAGED_SKIP",
                    "skipped": True,
                    "triage_decision": "BENIGN_NO_RULES_TRIGGERED",
                    "reason": triage["reason"],
                    "rule_flags": triage["rule_flags"],
                    "manual_override_available": True,
                    "groq_calls": 0,
                    "hindsight_calls": 0,
                    "advisory_only": True,
                }

        # 1. Single-mode: STATELESS only (strictly zero historical context)
        if resolved_mode == InvestigationMode.STATELESS:
            stateless_rule_flags = run_deterministic_checks(alert, history=[])
            stateless_report: Optional[InvestigationReport] = None
            stateless_provider = "error"
            try:
                stateless_report = self.agent.investigate_stateless(
                    alert=alert, rule_flags=stateless_rule_flags
                )
                stateless_report.linked_past_incidents = []
                stateless_report.what_memory_changed = None
                stateless_provider = self.agent.last_provider
                if stateless_report.error:
                    errors["stateless"] = stateless_report.error
                    warnings.append(f"Stateless report returned with error: {stateless_report.error}")
            except Exception as exc:
                err_msg = f"Stateless investigation failed ({type(exc).__name__}): {exc}"
                errors["stateless"] = err_msg
                warnings.append(err_msg)

            persisted = False
            if persist:
                try:
                    if is_new_payload:
                        self.storage.save_alert(alert)
                    if self._should_persist_report(alert.alert_id, stateless_report, warnings):
                        assert stateless_report is not None
                        self.storage.save_report(stateless_report)
                        persisted = True
                except (sqlite3.Error, OSError) as exc:
                    warnings.append(f"Failed to persist stateless report: {exc}")

            alert_status = self._safe_get_status(alert.alert_id)
            serialized_stateless = (
                stateless_report.model_dump(mode="json") if stateless_report is not None else None
            )
            return {
                "alert_id": alert.alert_id,
                "mode": InvestigationMode.STATELESS.value,
                "alert": alert.model_dump(mode="json"),
                "status": alert_status.value if alert_status else AlertStatus.PENDING.value,
                "rule_flags": _serialize_rule_flags(stateless_rule_flags),
                "stateless_rule_flags": _serialize_rule_flags(stateless_rule_flags),
                "report": serialized_stateless,
                "stateless": serialized_stateless,
                "agent_provider": stateless_provider,
                "persisted": persisted,
                "errors": errors,
                "warnings": warnings,
                "advisory_only": True,
                "requires_human_review": True,
            }

        # 2. Load historical alerts (excluding current/future, newest-first) & recall memory context
        history = self._safe_load_history(alert, warnings)
        hindsight_rule_flags = run_deterministic_checks(alert, history=history)
        effective_budget = (recall_budget or ("high" if include_reflection else "mid")).strip().lower()
        if effective_budget not in RECALL_BUDGET_TOKENS:
            effective_budget = "high" if include_reflection else "mid"
        effective_max_tokens = RECALL_BUDGET_TOKENS[effective_budget]

        (
            recalled_memories,
            memory_backend,
            memory_is_live,
            recall_explanations,
            workflow_comparisons,
            reflection_text,
            reflection_info,
        ) = self._safe_recall_context(
            alert=alert,
            top_k=top_k,
            include_reflection=include_reflection,
            warnings=warnings,
            recall_budget=effective_budget,
        )

        # 3. Single-mode: HINDSIGHT only
        if resolved_mode == InvestigationMode.HINDSIGHT:
            hindsight_report: Optional[InvestigationReport] = None
            hindsight_provider = "error"
            try:
                hindsight_report = self.agent.investigate_with_hindsight(
                    alert=alert,
                    rule_flags=hindsight_rule_flags,
                    memories=recalled_memories,
                    reflection=reflection_text,
                    recall_explanations=recall_explanations,
                    workflow_comparisons=workflow_comparisons,
                )
                hindsight_provider = self.agent.last_provider
                if hindsight_report.error:
                    errors["hindsight"] = hindsight_report.error
                    warnings.append(f"Hindsight report returned with error: {hindsight_report.error}")
            except Exception as exc:
                err_msg = f"Hindsight investigation failed ({type(exc).__name__}): {exc}"
                errors["hindsight"] = err_msg
                warnings.append(err_msg)

            persisted = False
            if persist:
                try:
                    if is_new_payload:
                        self.storage.save_alert(alert)
                    if self._should_persist_report(alert.alert_id, hindsight_report, warnings):
                        assert hindsight_report is not None
                        self.storage.save_report(hindsight_report)
                        self.storage.set_demo_state(
                            self._backend_meta_key(alert.alert_id), memory_backend
                        )
                        persisted = True
                except (sqlite3.Error, OSError) as exc:
                    warnings.append(f"Failed to persist hindsight report: {exc}")

            alert_status = self._safe_get_status(alert.alert_id)
            serialized_hindsight = (
                hindsight_report.model_dump(mode="json") if hindsight_report is not None else None
            )
            return {
                "alert_id": alert.alert_id,
                "mode": InvestigationMode.HINDSIGHT.value,
                "alert": alert.model_dump(mode="json"),
                "status": alert_status.value if alert_status else AlertStatus.PENDING.value,
                "rule_flags": _serialize_rule_flags(hindsight_rule_flags),
                "hindsight_rule_flags": _serialize_rule_flags(hindsight_rule_flags),
                "report": serialized_hindsight,
                "hindsight": serialized_hindsight,
                "recalled_memories": [m.model_dump(mode="json") for m in recalled_memories],
                "recall_explanations": recall_explanations,
                "workflow_comparisons": workflow_comparisons,
                "memory_backend": memory_backend,
                "memory_is_live_hindsight": memory_is_live,
                "recall_budget": effective_budget,
                "recall_max_tokens": effective_max_tokens,
                "reflection": reflection_text,
                "reflection_info": reflection_info,
                "agent_provider": hindsight_provider,
                "persisted": persisted,
                "errors": errors,
                "warnings": warnings,
                "advisory_only": True,
                "requires_human_review": True,
            }

        # 4. Dual mode: separate RuleFlags and independent failure handling per mode
        stateless_rule_flags = run_deterministic_checks(alert, history=[])

        stateless_report = None
        stateless_provider = "error"
        stateless_usage: Dict[str, Any] = {}
        try:
            stateless_report = self.agent.investigate_stateless(
                alert=alert, rule_flags=stateless_rule_flags
            )
            stateless_report.linked_past_incidents = []
            stateless_report.what_memory_changed = None
            stateless_provider = self.agent.last_provider
            stateless_usage = dict(getattr(self.agent, "last_usage", {}) or {})
            if stateless_report.error:
                errors["stateless"] = stateless_report.error
                warnings.append(f"Stateless report returned with error: {stateless_report.error}")
        except Exception as exc:
            err_msg = f"Stateless investigation failed ({type(exc).__name__}): {exc}"
            errors["stateless"] = err_msg
            warnings.append(err_msg)

        hindsight_report = None
        hindsight_provider = "error"
        hindsight_usage: Dict[str, Any] = {}
        try:
            hindsight_report = self.agent.investigate_with_hindsight(
                alert=alert,
                rule_flags=hindsight_rule_flags,
                memories=recalled_memories,
                reflection=reflection_text,
                recall_explanations=recall_explanations,
                workflow_comparisons=workflow_comparisons,
            )
            hindsight_provider = self.agent.last_provider
            hindsight_usage = dict(getattr(self.agent, "last_usage", {}) or {})
            if hindsight_report.error:
                errors["hindsight"] = hindsight_report.error
                warnings.append(f"Hindsight report returned with error: {hindsight_report.error}")
        except Exception as exc:
            err_msg = f"Hindsight investigation failed ({type(exc).__name__}): {exc}"
            errors["hindsight"] = err_msg
            warnings.append(err_msg)

        comparison: Optional[Dict[str, Any]] = None
        if stateless_report is not None and hindsight_report is not None:
            try:
                comparison = compare_investigations(
                    stateless=stateless_report,
                    hindsight=hindsight_report,
                    recalled_memories=recalled_memories,
                    recall_explanations=recall_explanations,
                    workflow_comparisons=workflow_comparisons,
                )
            except Exception as exc:
                comparison = None
                warnings.append(
                    f"Investigation comparison failed ({type(exc).__name__}): {exc}"
                )
        else:
            warnings.append(
                "Comparison unavailable because one or both investigation modes failed."
            )

        persisted = False
        if persist:
            try:
                persist_stateless = self._should_persist_report(
                    alert.alert_id, stateless_report, warnings
                )
                persist_hindsight = self._should_persist_report(
                    alert.alert_id, hindsight_report, warnings
                )
                if persist_stateless and persist_hindsight:
                    assert stateless_report is not None and hindsight_report is not None
                    dual_result = DualInvestigationResult(
                        alert=alert,
                        stateless=stateless_report,
                        hindsight=hindsight_report,
                        rule_flags=hindsight_rule_flags,
                        recalled_memories=recalled_memories,
                        reflection=reflection_text,
                    )
                    self.storage.save_dual_result(dual_result)
                    self.storage.set_demo_state(
                        self._backend_meta_key(alert.alert_id), memory_backend
                    )
                    self.storage.set_demo_state(
                        f"recall_budget:{alert.alert_id}", effective_budget
                    )
                    self.storage.set_demo_state(
                        self._stateless_flags_meta_key(alert.alert_id),
                        stateless_rule_flags.model_dump_json(),
                    )
                    persisted = True
                else:
                    if is_new_payload:
                        self.storage.save_alert(alert)
                    if persist_stateless and stateless_report is not None:
                        self.storage.save_report(stateless_report)
                        persisted = True
                    if persist_hindsight and hindsight_report is not None:
                        self.storage.save_report(hindsight_report)
                        self.storage.set_demo_state(
                            self._backend_meta_key(alert.alert_id), memory_backend
                        )
                        persisted = True
            except (sqlite3.Error, OSError) as exc:
                warnings.append(f"Failed to persist dual investigation result: {exc}")

        alert_status = self._safe_get_status(alert.alert_id)
        recall_meta = getattr(self.memory, "last_recall_metadata", {})
        stateless_triggered = set(stateless_rule_flags.triggered)
        hindsight_triggered = set(hindsight_rule_flags.triggered)
        attribution_breakdown = {
            "deterministic_current_flags": sorted(stateless_triggered),
            "deterministic_history_added_flags": sorted(hindsight_triggered - stateless_triggered),
            "recalled_threat_ids": [
                m.incident_id for m in recalled_memories
                if m.analyst_verdict == VerdictType.CONFIRMED_THREAT
            ],
            "recalled_routine_ids": [
                m.incident_id for m in recalled_memories
                if m.analyst_verdict == VerdictType.FALSE_POSITIVE
            ],
            "model_inference_providers": {
                "stateless": stateless_provider,
                "hindsight": hindsight_provider,
            },
        }
        return {
            "alert_id": alert.alert_id,
            "mode": "DUAL",
            "alert": alert.model_dump(mode="json"),
            "status": alert_status.value if alert_status else AlertStatus.PENDING.value,
            "rule_flags": _serialize_rule_flags(hindsight_rule_flags),
            "stateless_rule_flags": _serialize_rule_flags(stateless_rule_flags),
            "hindsight_rule_flags": _serialize_rule_flags(hindsight_rule_flags),
            "stateless": stateless_report.model_dump(mode="json") if stateless_report is not None else None,
            "hindsight": hindsight_report.model_dump(mode="json") if hindsight_report is not None else None,
            "comparison": comparison,
            "recalled_memories": [m.model_dump(mode="json") for m in recalled_memories],
            "threat_memories": [
                m.model_dump(mode="json") for m in recalled_memories
                if m.analyst_verdict == VerdictType.CONFIRMED_THREAT
            ],
            "routine_memories": [
                m.model_dump(mode="json") for m in recalled_memories
                if m.analyst_verdict == VerdictType.FALSE_POSITIVE
            ],
            "recall_explanations": recall_explanations,
            "workflow_comparisons": workflow_comparisons,
            "recall_metadata": recall_meta,
            "memory_efficiency": self.memory.efficiency_stats() if hasattr(self.memory, "efficiency_stats") else {},
            "agent_usage": {
                "stateless": stateless_usage,
                "hindsight": hindsight_usage,
                "total_groq_calls": int(stateless_usage.get("groq_calls", 0)) + int(hindsight_usage.get("groq_calls", 0)),
                "total_input_tokens": int(stateless_usage.get("input_tokens", 0)) + int(hindsight_usage.get("input_tokens", 0)),
                "total_output_tokens": int(stateless_usage.get("output_tokens", 0)) + int(hindsight_usage.get("output_tokens", 0)),
                "total_tokens": int(stateless_usage.get("total_tokens", 0)) + int(hindsight_usage.get("total_tokens", 0)),
                "total_latency_ms": round(float(stateless_usage.get("latency_ms", 0.0)) + float(hindsight_usage.get("latency_ms", 0.0)), 2),
            },
            "attribution_breakdown": attribution_breakdown,
            "memory_backend": memory_backend,
            "memory_is_live_hindsight": memory_is_live,
            "recall_budget": effective_budget,
            "recall_max_tokens": effective_max_tokens,
            "reflection": reflection_text,
            "reflection_info": reflection_info,
            "providers": {
                "stateless": stateless_provider,
                "hindsight": hindsight_provider,
            },
            "persisted": persisted,
            "errors": errors,
            "warnings": warnings,
            "advisory_only": True,
            "requires_human_review": True,
        }

    def _safe_get_status(self, alert_id: str) -> Optional[AlertStatus]:
        try:
            return self.storage.get_alert_status(alert_id)
        except (sqlite3.Error, OSError):
            return None

    def get_investigation(
        self,
        alert_id: str,
        mode: InvestigationMode | str = InvestigationMode.HINDSIGHT,
    ) -> Optional[Dict[str, Any]]:
        """Fetch a persisted single-mode InvestigationReport for an alert."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise InvalidAlertError("alert_id must be a non-empty string.")
        norm_mode = _normalize_mode(mode)
        if norm_mode is None:
            raise InvalidAlertError("get_investigation requires 'STATELESS' or 'HINDSIGHT' mode.")

        clean_id = alert_id.strip()
        try:
            report = self.storage.get_report(clean_id, norm_mode)
            if report is None:
                return None
            status = self.storage.get_alert_status(clean_id)
        except (sqlite3.Error, OSError) as exc:
            raise StorageOperationError(
                f"Failed to load {norm_mode.value} report for '{clean_id}': {exc}"
            ) from exc

        return {
            "alert_id": clean_id,
            "mode": norm_mode.value,
            "status": status.value if status else AlertStatus.PENDING.value,
            "report": report.model_dump(mode="json"),
            "advisory_only": True,
            "requires_human_review": True,
        }

    def get_dual_investigation(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a persisted DualInvestigationResult enriched with explanations and comparison."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise InvalidAlertError("alert_id must be a non-empty string.")
        clean_id = alert_id.strip()

        try:
            dual = self.storage.get_dual_result(clean_id)
            if dual is None:
                return None
            status = self.storage.get_alert_status(clean_id)
            stored_backend = self.storage.get_demo_state(self._backend_meta_key(clean_id))
            stored_budget = (self.storage.get_demo_state(f"recall_budget:{clean_id}") or "high").lower()
            if stored_budget not in RECALL_BUDGET_TOKENS:
                stored_budget = "high"
            stored_stateless_flags_json = self.storage.get_demo_state(
                self._stateless_flags_meta_key(clean_id)
            )
        except (sqlite3.Error, OSError) as exc:
            raise StorageOperationError(
                f"Failed to load dual investigation for '{clean_id}': {exc}"
            ) from exc

        warnings: List[str] = []
        stateless_rule_flags: Optional[RuleFlags] = None
        if stored_stateless_flags_json:
            try:
                stateless_rule_flags = RuleFlags.model_validate_json(stored_stateless_flags_json)
            except ValidationError as exc:
                warnings.append(f"Could not parse saved stateless rule flags: {exc}")
        recall_explanations: List[Dict[str, Any]] = []
        workflow_comparisons: List[Dict[str, Any]] = []
        if dual.recalled_memories:
            try:
                recall_explanations = self.memory.explain_recall(dual.alert, dual.recalled_memories)
            except Exception as exc:
                warnings.append(f"Could not compute recall explanations: {exc}")
            try:
                workflow_comparisons = self.memory.compare_workflow_behavior(
                    dual.alert, dual.recalled_memories
                )
            except Exception as exc:
                warnings.append(f"Could not compute behavioural comparisons: {exc}")

        comparison: Optional[Dict[str, Any]] = None
        try:
            comparison = compare_investigations(
                stateless=dual.stateless,
                hindsight=dual.hindsight,
                recalled_memories=dual.recalled_memories,
                recall_explanations=recall_explanations,
                workflow_comparisons=workflow_comparisons,
            )
        except Exception as exc:
            comparison = None
            warnings.append(
                f"Investigation comparison failed ({type(exc).__name__}): {exc}"
            )

        memory_backend = stored_backend or self.memory.backend_name
        return {
            "alert_id": clean_id,
            "mode": "DUAL",
            "alert": dual.alert.model_dump(mode="json"),
            "status": status.value if status else AlertStatus.INVESTIGATED.value,
            "rule_flags": _serialize_rule_flags(dual.rule_flags),
            "stateless_rule_flags": (
                _serialize_rule_flags(stateless_rule_flags)
                if stateless_rule_flags is not None
                else None
            ),
            "hindsight_rule_flags": _serialize_rule_flags(dual.rule_flags),
            "stateless": dual.stateless.model_dump(mode="json"),
            "hindsight": dual.hindsight.model_dump(mode="json"),
            "comparison": comparison,
            "recalled_memories": [m.model_dump(mode="json") for m in dual.recalled_memories],
            "recall_explanations": recall_explanations,
            "workflow_comparisons": workflow_comparisons,
            "memory_backend": memory_backend,
            "memory_is_live_hindsight": memory_backend == "hindsight_cloud",
            "recall_budget": stored_budget,
            "recall_max_tokens": RECALL_BUDGET_TOKENS[stored_budget],
            "reflection": dual.reflection,
            "warnings": warnings,
            "advisory_only": True,
            "requires_human_review": True,
        }

    # ─────────────────────────────────────────────────────────
    # Human analyst verdict & memory retention
    # ─────────────────────────────────────────────────────────
    def submit_analyst_verdict(
        self,
        alert_id: str,
        verdict: VerdictType | str,
        note: Optional[str] = None,
        analyst_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Persist a human analyst verdict and retain the incident + rationale in memory."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise InvalidAlertError("alert_id must be a non-empty string.")
        clean_id = alert_id.strip()
        norm_verdict = _normalize_verdict(verdict)

        try:
            alert = self.storage.get_alert(clean_id)
        except (sqlite3.Error, OSError) as exc:
            raise StorageOperationError(f"Failed to load alert '{clean_id}': {exc}") from exc
        if alert is None:
            raise AlertNotFoundError(f"Alert '{clean_id}' was not found.")

        try:
            analyst_verdict = AnalystVerdict(
                alert_id=clean_id,
                verdict=norm_verdict,
                note=note,
                analyst_id=analyst_id,
            )
        except ValidationError as exc:
            raise InvalidAlertError(f"Invalid analyst verdict payload: {exc}") from exc

        warnings: List[str] = []
        try:
            self.storage.save_verdict(analyst_verdict)
            actual_status = self.storage.get_alert_status(clean_id)
            report = (
                self.storage.get_report(clean_id, InvestigationMode.HINDSIGHT)
                or self.storage.get_report(clean_id, InvestigationMode.STATELESS)
            )
        except (sqlite3.Error, OSError) as exc:
            raise StorageOperationError(f"Failed to save analyst verdict for '{clean_id}': {exc}") from exc

        resolved = actual_status == AlertStatus.RESOLVED
        if not resolved:
            warnings.append(
                f"Verdict saved, but alert status in storage is "
                f"'{actual_status.value if actual_status else 'UNKNOWN'}' instead of RESOLVED."
            )

        retained_record_dict: Optional[Dict[str, Any]] = None
        memory_retained = False
        memory_backend = "unavailable"
        memory_is_live = False

        try:
            record = self.memory.retain_incident(
                alert=alert,
                verdict=analyst_verdict,
                analyst_note=analyst_verdict.note or "",
                report=report,
            )
            retained_record_dict = record.to_dict()
            memory_retained = True
            memory_backend = record.backend
            memory_is_live = record.backend == "hindsight_cloud"
            if not memory_is_live:
                warnings.append(
                    "Verdict saved locally in fallback memory; Hindsight Cloud was unavailable or unconfigured."
                )
        except Exception as exc:
            warnings.append(f"Verdict saved to storage, but memory retention failed: {exc}")

        return {
            "alert_id": clean_id,
            "status": actual_status.value if actual_status is not None else AlertStatus.PENDING.value,
            "resolved": resolved,
            "verdict": analyst_verdict.model_dump(mode="json"),
            "verdict_saved": True,
            "memory_retained": memory_retained,
            "memory_backend": memory_backend,
            "memory_is_live_hindsight": memory_is_live,
            "retained_record": retained_record_dict,
            "warnings": warnings,
        }

    # ─────────────────────────────────────────────────────────
    # Memory graph, provenance & status endpoints
    # ─────────────────────────────────────────────────────────
    def seed_demo_memory(self) -> int:
        """Reset the memory bank and retain curated starter threat/routine cases."""
        self.memory.reset_bank()
        seeded = 0
        for alert in self.storage.list_alerts():
            role = alert.metadata.get("demo_role")
            if role in {"seed_threat", "seed_fp"}:
                verdict = (
                    VerdictType.CONFIRMED_THREAT
                    if role == "seed_threat"
                    else VerdictType.FALSE_POSITIVE
                )
                self.submit_analyst_verdict(
                    alert.alert_id,
                    verdict,
                    "Curated synthetic demo verdict.",
                )
                seeded += 1
        return seeded

    def get_memory_graph(self, alert_id: Optional[str] = None) -> Dict[str, Any]:
        """Build the observed/recalled entity graph (full bank or focused on one alert)."""
        alert: Optional[Alert] = None
        memories: Optional[List[RecalledMemory]] = None
        warnings: List[str] = []
        memory_backend = self.memory.backend_name

        if alert_id is not None and str(alert_id).strip():
            clean_id = str(alert_id).strip()
            try:
                alert = self.storage.get_alert(clean_id)
            except (sqlite3.Error, OSError) as exc:
                raise StorageOperationError(f"Failed to load alert '{clean_id}': {exc}") from exc
            if alert is None:
                raise AlertNotFoundError(f"Alert '{clean_id}' was not found.")

            try:
                dual = self.storage.get_dual_result(clean_id)
                if dual is not None:
                    memories = dual.recalled_memories
                    stored_backend = self.storage.get_demo_state(self._backend_meta_key(clean_id))
                    if stored_backend:
                        memory_backend = stored_backend
            except (sqlite3.Error, OSError) as exc:
                warnings.append(f"Could not read saved recalled memories: {exc}")

            if memories is None:
                try:
                    memories, memory_backend = self.memory.recall_related(alert)
                except Exception as exc:
                    warnings.append(f"Could not recall memories for graph: {exc}")
                    memories = []
                    memory_backend = "unavailable"

        try:
            graph = self.memory.build_memory_graph(alert=alert, memories=memories)
        except Exception as exc:
            warnings.append(f"Failed to build memory graph: {exc}")
            graph = {
                "bank_id": self.memory.bank_id,
                "node_count": 0,
                "edge_count": 0,
                "nodes": [],
                "edges": [],
            }

        graph["memory_backend"] = memory_backend
        graph["memory_is_live_hindsight"] = memory_backend == "hindsight_cloud"
        graph["warnings"] = warnings
        return graph

    def get_incident_provenance(self, incident_id: str) -> Dict[str, Any]:
        """Return full provenance (alert, reports, verdict, retained memory) for an incident ID."""
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise InvalidAlertError("incident_id must be a non-empty string.")
        clean_id = incident_id.strip()

        try:
            provenance = self.memory.get_incident_provenance(clean_id)
        except (sqlite3.Error, OSError) as exc:
            raise StorageOperationError(f"Failed to load provenance for '{clean_id}': {exc}") from exc
        except Exception as exc:
            return {
                "incident_id": clean_id,
                "found": False,
                "original_alert": None,
                "stateless_report": None,
                "hindsight_report": None,
                "analyst_verdict": None,
                "retained_memory": None,
                "memory_backend": self.memory.backend_name,
                "memory_is_live_hindsight": self.memory.is_live_hindsight,
                "error": str(exc),
            }

        provenance["memory_backend"] = self.memory.backend_name
        provenance["memory_is_live_hindsight"] = self.memory.is_live_hindsight
        return provenance

    def get_memory_status(self, include_reflection: bool = False) -> Dict[str, Any]:
        """Return honest Hindsight vs. local_fallback status, retained records, and optional reflection."""
        try:
            summary = self.memory.status_summary()
            records = self.memory.records()
        except Exception as exc:
            return {
                "backend": "unavailable",
                "live_hindsight": False,
                "cloud_configured": False,
                "bank_configured": False,
                "bank_id": getattr(self.memory, "bank_id", None),
                "retained_count": 0,
                "recent_records": [],
                "reflection": None,
                "last_error": str(exc),
            }

        reflection_info: Optional[Dict[str, Any]] = None
        if include_reflection:
            try:
                reflection_info = self.memory.reflect_with_provenance()
            except Exception as exc:
                reflection_info = {
                    "text": "",
                    "backend": "unavailable",
                    "is_cloud_reflection": False,
                    "based_on_memories": [],
                    "based_on_directives": [],
                    "error": str(exc),
                }

        return {
            **summary,
            "recent_records": records[:20],
            "reflection": reflection_info,
        }

    def get_agent_status(self) -> Dict[str, Any]:
        """Return Groq agent configuration and last-provider status."""
        summary = self.agent.status_summary()
        return {
            **summary,
            "mode": "live_groq" if summary.get("configured") else "local_rule_baseline",
            "advisory_only": True,
        }

    def get_dashboard_summary(self) -> Dict[str, Any]:
        """Aggregate queue counts, surface/risk/verdict breakdowns, and subsystem status."""
        warnings: List[str] = []
        counts = {
            "alerts": 0,
            "pending": 0,
            "investigated": 0,
            "resolved": 0,
            "reports": 0,
            "verdicts": 0,
        }
        surface_counts: Dict[str, int] = {s.value: 0 for s in Surface}
        verdict_counts: Dict[str, int] = {v.value: 0 for v in VerdictType}
        risk_counts: Dict[str, Dict[str, int]] = {
            InvestigationMode.STATELESS.value: {r.value: 0 for r in RiskLevel},
            InvestigationMode.HINDSIGHT.value: {r.value: 0 for r in RiskLevel},
        }

        try:
            counts = self.storage.get_counts()
            for alert in self.storage.list_alerts():
                surface_counts[alert.surface.value] = surface_counts.get(alert.surface.value, 0) + 1
            for verdict in self.storage.list_verdicts():
                verdict_counts[verdict.verdict.value] = verdict_counts.get(verdict.verdict.value, 0) + 1
            for report in self.storage.list_reports():
                mode_bucket = risk_counts.setdefault(report.mode.value, {r.value: 0 for r in RiskLevel})
                mode_bucket[report.risk_level.value] = mode_bucket.get(report.risk_level.value, 0) + 1
        except (sqlite3.Error, OSError) as exc:
            warnings.append(f"Storage summary unavailable: {exc}")

        memory_status = self.get_memory_status(include_reflection=False)
        agent_status = self.get_agent_status()

        return {
            "counts": counts,
            "by_surface": surface_counts,
            "by_verdict": verdict_counts,
            "by_risk_level": risk_counts,
            "memory": {
                "backend": memory_status.get("backend"),
                "live_hindsight": memory_status.get("live_hindsight"),
                "cloud_configured": memory_status.get("cloud_configured"),
                "bank_id": memory_status.get("bank_id"),
                "retained_count": memory_status.get("retained_count", 0),
                "last_error": memory_status.get("last_error", ""),
            },
            "agent": agent_status,
            "advisory_only": True,
            "warnings": warnings,
        }

    def system_status(self) -> Dict[str, Any]:
        """Return JSON-serializable availability and status for SQLite, Groq agent, and Hindsight memory.

        Never makes external API calls and never exposes API keys or secrets.
        """
        storage_available = False
        storage_counts: Dict[str, int] = {
            "alerts": 0,
            "pending": 0,
            "investigated": 0,
            "resolved": 0,
            "reports": 0,
            "verdicts": 0,
        }
        storage_error = ""
        try:
            storage_counts = self.storage.get_counts()
            storage_available = True
        except Exception as exc:
            storage_error = f"{type(exc).__name__}: {exc}"

        try:
            agent_status = self.get_agent_status()
            agent_available = True
        except Exception as exc:
            agent_available = False
            agent_status = {
                "configured": False,
                "mode": "unavailable",
                "model": getattr(self.agent, "model", None),
                "fallback_model": getattr(self.agent, "fallback_model", None),
                "last_provider": "error",
                "last_error": f"{type(exc).__name__}: {exc}",
                "advisory_only": True,
            }

        try:
            memory_summary = self.memory.status_summary()
            memory_available = memory_summary.get("backend") != "unavailable"
        except Exception as exc:
            memory_available = False
            memory_summary = {
                "backend": "unavailable",
                "live_hindsight": False,
                "cloud_configured": False,
                "bank_configured": False,
                "bank_id": getattr(self.memory, "bank_id", None),
                "retained_count": 0,
                "last_error": f"{type(exc).__name__}: {exc}",
            }

        groq_configured = bool(agent_status.get("configured", False))
        overall_status = (
            "ok"
            if storage_available and agent_available and memory_available
            else "degraded"
            if storage_available or agent_available or memory_available
            else "error"
        )

        return {
            "status": overall_status,
            "advisory_only": True,
            "storage": {
                "available": storage_available,
                "backend": "sqlite",
                "db_path": str(getattr(self.storage, "db_path", "")),
                "counts": storage_counts,
                "error": storage_error,
            },
            "agent": {
                "available": agent_available,
                "provider": "groq" if groq_configured else "local_rule_baseline",
                "configured": groq_configured,
                "mode": agent_status.get("mode", "local_rule_baseline"),
                "model": agent_status.get("model"),
                "fallback_model": agent_status.get("fallback_model"),
                "last_provider": agent_status.get("last_provider"),
                "last_error": agent_status.get("last_error", ""),
            },
            "memory": {
                "available": memory_available,
                "backend": memory_summary.get("backend", "local_fallback"),
                "live_hindsight": bool(memory_summary.get("live_hindsight", False)),
                "cloud_configured": bool(memory_summary.get("cloud_configured", False)),
                "bank_configured": bool(memory_summary.get("bank_configured", False)),
                "bank_id": memory_summary.get("bank_id"),
                "retained_count": int(memory_summary.get("retained_count", 0)),
                "last_error": memory_summary.get("last_error", ""),
            },
            "warnings": list(self._startup_warnings),
        }

    def seed_demo_memory(self) -> Dict[str, Any]:
        """Idempotently seed interconnected synthetic hospital security memories.

        Uses only existing memory (`records`, `retain_incident`) and storage (`set_demo_state`)
        interfaces. Falls back cleanly to local memory storage when Hindsight Cloud is unavailable.
        """
        demo_cases: List[Tuple[Alert, AnalystVerdict]] = [
            (
                Alert(
                    alert_id="DEMO-MEM-001",
                    surface=Surface.EHR_DB,
                    timestamp=datetime(2026, 12, 10, 2, 0, tzinfo=timezone.utc),
                    account="rad_backup_svc",
                    app_id="pacs-nightly-backup",
                    source_ip="10.24.8.12",
                    external_domain="pacs-vault.hospital.internal",
                    phi_types=["imaging_metadata", "mrn"],
                    query_count=420,
                    description=(
                        "Scheduled nightly radiology PACS backup transferred imaging metadata "
                        "to approved hospital archive pacs-vault.hospital.internal."
                    ),
                    metadata={
                        "title": "Approved nightly radiology PACS backup",
                        "department": "Radiology",
                        "target_department": "Radiology",
                        "user_role": "service_account",
                        "patient_cohort": "radiology-pacs-archive",
                    },
                ),
                AnalystVerdict(
                    alert_id="DEMO-MEM-001",
                    verdict=VerdictType.FALSE_POSITIVE,
                    note=(
                        "Verified legitimate scheduled 02:00 UTC radiology backup under CHG-4412 "
                        "to previously approved destination pacs-vault.hospital.internal; "
                        "zero external egress and scope limited to imaging_metadata and mrn."
                    ),
                    analyst_id="soc_demo_seed",
                    timestamp=datetime(2026, 12, 10, 8, 15, tzinfo=timezone.utc),
                ),
            ),
            (
                Alert(
                    alert_id="DEMO-MEM-002",
                    surface=Surface.OUTBOUND_API,
                    timestamp=datetime(2026, 12, 12, 2, 14, tzinfo=timezone.utc),
                    account="rad_backup_svc",
                    app_id="pacs-nightly-backup",
                    source_ip="10.24.8.12",
                    external_domain="radiology-drop.external-transfer.example",
                    phi_types=["imaging_metadata", "mrn", "diagnosis", "ssn"],
                    query_count=1850,
                    description=(
                        "Radiology backup service exported 1850 records including diagnosis and SSN "
                        "to unapproved external destination radiology-drop.external-transfer.example."
                    ),
                    metadata={
                        "title": "Suspicious radiology export to unapproved destination",
                        "department": "Radiology",
                        "target_department": "Oncology",
                        "user_role": "service_account",
                        "patient_cohort": "radiology-oncology-bulk",
                    },
                ),
                AnalystVerdict(
                    alert_id="DEMO-MEM-002",
                    verdict=VerdictType.CONFIRMED_THREAT,
                    note=(
                        "Behavioural deviation from approved backup DEMO-MEM-001: same "
                        "rad_backup_svc account and pacs-nightly-backup app, but destination "
                        "changed from pacs-vault.hospital.internal to unapproved external domain "
                        "radiology-drop.external-transfer.example with expanded PHI (diagnosis, ssn) "
                        "and 4x record volume."
                    ),
                    analyst_id="soc_demo_seed",
                    timestamp=datetime(2026, 12, 12, 9, 5, tzinfo=timezone.utc),
                ),
            ),
            (
                Alert(
                    alert_id="DEMO-MEM-003",
                    surface=Surface.IAM,
                    timestamp=datetime(2026, 12, 13, 3, 5, tzinfo=timezone.utc),
                    account="nurse.synth_keller",
                    app_id="hospital-sso",
                    source_ip="198.51.100.77",
                    external_domain="sso-relay.untrusted.example",
                    phi_types=[],
                    query_count=14,
                    description=(
                        "14 failed MFA attempts for nurse.synth_keller followed by off-network "
                        "login from 198.51.100.77 and attempted role elevation to EHR bulk export."
                    ),
                    metadata={
                        "title": "Compromised employee account login and privilege escalation",
                        "department": "Emergency",
                        "target_department": "Oncology",
                        "user_role": "registered_nurse",
                    },
                ),
                AnalystVerdict(
                    alert_id="DEMO-MEM-003",
                    verdict=VerdictType.CONFIRMED_THREAT,
                    note=(
                        "Confirmed compromised employee account nurse.synth_keller via credential "
                        "phishing: repeated failed MFA followed by off-network login from "
                        "198.51.100.77 and unauthorized EHR export privilege request."
                    ),
                    analyst_id="soc_demo_seed",
                    timestamp=datetime(2026, 12, 13, 7, 40, tzinfo=timezone.utc),
                ),
            ),
            (
                Alert(
                    alert_id="DEMO-MEM-004",
                    surface=Surface.EHR_DB,
                    timestamp=datetime(2026, 12, 13, 3, 18, tzinfo=timezone.utc),
                    account="nurse.synth_keller",
                    app_id="ehr-clinical-portal",
                    source_ip="198.51.100.77",
                    external_domain=None,
                    phi_types=["mrn", "diagnosis", "billing_code", "ssn"],
                    query_count=312,
                    description=(
                        "Unusual 03:18 UTC off-hours bulk EHR lookup of 312 oncology inpatient "
                        "charts by Emergency nurse account nurse.synth_keller from 198.51.100.77."
                    ),
                    metadata={
                        "title": "Unusual off-hours cross-department EHR access",
                        "department": "Emergency",
                        "target_department": "Oncology",
                        "user_role": "registered_nurse",
                        "patient_cohort": "oncology-inpatient",
                    },
                ),
                AnalystVerdict(
                    alert_id="DEMO-MEM-004",
                    verdict=VerdictType.CONFIRMED_THREAT,
                    note=(
                        "Linked to compromised IAM session DEMO-MEM-003: nurse.synth_keller was "
                        "off-roster at 03:18 UTC and queried 312 out-of-department oncology charts "
                        "containing SSN and billing PHI from suspicious IP 198.51.100.77."
                    ),
                    analyst_id="soc_demo_seed",
                    timestamp=datetime(2026, 12, 13, 8, 10, tzinfo=timezone.utc),
                ),
            ),
            (
                Alert(
                    alert_id="DEMO-MEM-005",
                    surface=Surface.CHATBOT_AI,
                    timestamp=datetime(2026, 12, 14, 6, 30, tzinfo=timezone.utc),
                    account="dr.synth_patel",
                    app_id="clinical-handover-assistant",
                    source_ip="10.20.4.18",
                    external_domain=None,
                    phi_types=["diagnosis"],
                    query_count=24,
                    description=(
                        "Routine 06:30 UTC shift handover summarization in internal clinical "
                        "handover assistant for Oncology Ward B with zero external egress."
                    ),
                    metadata={
                        "title": "Approved internal clinical handover assistant workflow",
                        "department": "Oncology",
                        "target_department": "Oncology",
                        "user_role": "attending_physician",
                        "patient_cohort": "oncology-ward-b",
                    },
                ),
                AnalystVerdict(
                    alert_id="DEMO-MEM-005",
                    verdict=VerdictType.FALSE_POSITIVE,
                    note=(
                        "Verified routine Oncology Ward B shift handover on internal hospital "
                        "VLAN 10.20.4.18 with zero external domain egress and diagnosis-only scope."
                    ),
                    analyst_id="soc_demo_seed",
                    timestamp=datetime(2026, 12, 14, 9, 0, tzinfo=timezone.utc),
                ),
            ),
        ]

        warnings: List[str] = []
        existing_ids: set[str] = set()
        try:
            existing_ids = {
                str(rec.get("alert_id", ""))
                for rec in self.memory.records()
                if isinstance(rec, dict) and rec.get("alert_id")
            }
        except Exception as exc:
            warnings.append(f"Could not inspect existing memory records before seeding: {exc}")

        seeded_ids: List[str] = []
        skipped_ids: List[str] = []
        memory_backend = getattr(self.memory, "backend_name", "local_fallback")

        for alert, verdict in demo_cases:
            if alert.alert_id in existing_ids:
                skipped_ids.append(alert.alert_id)
                continue
            try:
                record = self.memory.retain_incident(
                    alert=alert,
                    verdict=verdict,
                    analyst_note=verdict.note or "",
                )
                seeded_ids.append(alert.alert_id)
                existing_ids.add(alert.alert_id)
                memory_backend = record.backend
            except Exception as exc:
                warnings.append(f"Failed to seed demo memory '{alert.alert_id}': {exc}")

        try:
            self.storage.set_demo_state("demo_memory_seeded", "true")
            self.storage.set_demo_state("demo_memory_seeded_at", utc_now().isoformat())
        except (sqlite3.Error, OSError) as exc:
            warnings.append(f"Could not update demo_state metadata after memory seeding: {exc}")

        retained_count = len(existing_ids)
        try:
            retained_count = len(self.memory.records())
        except Exception:
            pass

        return {
            "seeded": len(seeded_ids),
            "skipped": len(skipped_ids),
            "total_demo_incidents": len(demo_cases),
            "retained_count": retained_count,
            "seeded_ids": seeded_ids,
            "skipped_ids": skipped_ids,
            "memory_backend": memory_backend,
            "memory_is_live_hindsight": memory_backend == "hindsight_cloud",
            "warnings": warnings,
        }


__all__ = [
    "ThreatMindService",
    "ServiceError",
    "AlertNotFoundError",
    "InvalidAlertError",
    "StorageOperationError",
]
