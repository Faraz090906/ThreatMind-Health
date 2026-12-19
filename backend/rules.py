"""Deterministic checks on observable alert evidence.

These rules run BEFORE the LLM investigator and evaluate strictly observable facts
(no ground-truth dataset labels, no inferred intent). Any triggered flag serves as
transparent evidence for human analysts and downstream Hindsight comparison.
"""
from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

from backend.schemas import Alert, RuleFlags

# Core approved internal hospital hosts (always allowlisted).
_CORE_APPROVED_DOMAINS: frozenset[str] = frozenset({
    "ehr.hospital.internal",
    "pacs.hospital.internal",
    "sso.hospital.internal",
    "fhir.hospital.internal",
    "lab-partner.hospital.local",
    "pharmacy-sync.hospital.local",
    "radiology-qa.hospital.internal",
    "public-health-deid.hospital.local",
})


def _load_approved_domains() -> set[str]:
    """Sync APPROVED_DOMAINS with all active integrations in data/hospital_catalog.json."""
    domains = set(_CORE_APPROVED_DOMAINS)
    catalog_path = Path(__file__).resolve().parent.parent / "data" / "hospital_catalog.json"
    if catalog_path.exists():
        try:
            payload = json.loads(catalog_path.read_text(encoding="utf-8"))
            for item in payload.get("integrations", []) or []:
                if item.get("active", True) and item.get("domain"):
                    domains.add(str(item["domain"]).strip().lower())
        except (OSError, ValueError, TypeError):
            pass
    return domains


# Approved internal hospital hosts and allowlisted synthetic partner integration domains.
# Any external destination outside this set raises the `unknown_domain` deterministic flag.
APPROVED_DOMAINS: set[str] = _load_approved_domains()

# Sanitized chatbot/access indicator tags emitted by HospitalService.record_chat_event().
_ESCALATION_INDICATOR_TAGS: frozenset[str] = frozenset({
    "prompt_override",
    "system_prompt_probe",
    "cross_patient_probe",
    "sql_probe",
    "role_spoof",
    "jailbreak_probe",
    "credential_probe",
    "indirect_injection",
    "repeated_probe_burst",
    "disallowed_tool_call",
    "output_dlp_secret_redacted",
    "output_dlp_unauthorized_patient_ref",
})
_UNAUTHORIZED_INDICATOR_TAGS: frozenset[str] = frozenset({
    "unauthorized_patient_ref",
    "unauthorized_pharmacy_ref",
    "unauthorized_lab_ref",
    "unauthorized_tool_patient_arg",
    "disallowed_tool_call",
    "output_dlp_unauthorized_patient_ref",
    "cross_patient_probe",
})

# Distinct 24h resource enumeration thresholds:
# - Suspicious (denied or cross-department) references flag early at >= 3 (IDOR/BOLA enumeration).
# - Authorized assigned clinician reads use a higher threshold (>= 15) to avoid false positives
#   during routine morning rounds while still surfacing mass chart scraping.
SUSPICIOUS_ENUMERATION_THRESHOLD = 3
AUTHORIZED_VOLUME_THRESHOLD = 15


def run_deterministic_checks(alert: Alert, history: list[Alert] | None = None) -> RuleFlags:
    """Evaluate fast, explainable security rules on a single Alert and optional prior history."""
    text = alert.description.lower()
    meta = alert.metadata or {}

    # Normalize structured hospital event metadata produced by HospitalService._event().
    event_type = str(meta.get("event_type") or "").lower()
    outcome = str(meta.get("outcome") or "").lower()
    department = str(meta.get("department") or "").strip().lower()
    target_department = str(meta.get("target_department") or "").strip().lower()
    resource_ref = str(meta.get("resource_ref") or meta.get("resource_reference") or "").strip()
    prompt_injection_detected = bool(meta.get("prompt_injection_detected"))
    raw_tags = meta.get("indicator_tags") or []
    indicator_tags = {
        str(t).strip().lower()
        for t in (raw_tags if isinstance(raw_tags, (list, tuple, set)) else [raw_tags])
        if str(t).strip()
    }

    # Check destination allowlist and volume thresholds on the current event.
    domain = (alert.external_domain or str(meta.get("destination") or "")).strip().lower()
    count = alert.query_count or 0
    unknown_domain = bool(domain and domain not in APPROVED_DOMAINS)

    # Strictly retrospective 7-day correlation window: excludes current alert and any future timestamps.
    prior = [
        a for a in history or []
        if a.alert_id != alert.alert_id
        and a.timestamp <= alert.timestamp
        and alert.timestamp - a.timestamp <= timedelta(days=7)
        and (
            (alert.account and a.account == alert.account)
            or (alert.app_id and a.app_id == alert.app_id)
        )
    ]

    # Per-account historical counters for brute-force auth, repeated denials, and IDOR/patient enumeration.
    same_account_prior = [a for a in prior if alert.account and a.account == alert.account]
    prior_denied_logins = sum(
        1 for a in same_account_prior
        if str((a.metadata or {}).get("event_type", "")).lower() == "login"
        and str((a.metadata or {}).get("outcome", "")).lower() == "denied"
    )
    prior_denied_access = sum(
        1 for a in same_account_prior
        if str((a.metadata or {}).get("event_type", "")).lower() != "login"
        and str((a.metadata or {}).get("outcome", "")).lower() == "denied"
    )

    # Separate 24-hour distinct resource counts:
    # 1) suspicious_distinct_resources: denied accesses OR cross-department lookups (low threshold >= 3)
    # 2) all_distinct_resources: all resources including authorized clinician reads (higher threshold >= 15)
    suspicious_distinct_resources: set[str] = set()
    all_distinct_resources: set[str] = set()
    for a in same_account_prior:
        if alert.timestamp - a.timestamp > timedelta(hours=24):
            continue
        a_meta = a.metadata or {}
        ref = str(a_meta.get("resource_ref") or a_meta.get("resource_reference") or "").strip()
        if not ref:
            continue
        all_distinct_resources.add(ref)
        a_outcome = str(a_meta.get("outcome") or "").lower()
        a_dept = str(a_meta.get("department") or "").strip().lower()
        a_tdept = str(a_meta.get("target_department") or "").strip().lower()
        if a_outcome == "denied" or (a_dept and a_tdept and a_dept != a_tdept):
            suspicious_distinct_resources.add(ref)

    if resource_ref:
        all_distinct_resources.add(resource_ref)
        if outcome == "denied" or (department and target_department and department != target_department):
            suspicious_distinct_resources.add(resource_ref)

    # Surface-specific deterministic indicators (facts only; never proof of malicious intent).
    unauthorized_access = bool(
        (outcome == "denied" and event_type != "login")
        or prompt_injection_detected
        or bool(indicator_tags & _UNAUTHORIZED_INDICATOR_TAGS)
        or "unauthorized" in text
        or "access denied" in text
    )
    repeated_failed_auth = bool(
        ("repeated" in text and ("mfa" in text or "sign-in" in text))
        or (event_type == "login" and outcome == "denied" and prior_denied_logins >= 2)
    )
    unusual_access_volume = bool(
        count >= 50
        or (unauthorized_access and prior_denied_access >= 1)
        or "repeated_probe_burst" in indicator_tags
        or len(suspicious_distinct_resources) >= SUSPICIOUS_ENUMERATION_THRESHOLD
        or len(all_distinct_resources) >= AUTHORIZED_VOLUME_THRESHOLD
    )
    privilege_escalation = bool(
        prompt_injection_detected
        or bool(indicator_tags & _ESCALATION_INDICATOR_TAGS)
        or any(s in text for s in ("wildcard", "scope escalation", "over-scoped", "prompt injection"))
        or (outcome == "denied" and department and target_department and department != target_department)
    )
    sensitive_data_export = bool(
        (count >= 25 and alert.phi_types and unknown_domain)
        or (event_type == "export" and (unknown_domain or outcome == "denied"))
    )

    flags = RuleFlags(
        unauthorized_access=unauthorized_access,
        possible_phi=bool(alert.phi_types),
        off_hours=alert.timestamp.hour >= 22 or alert.timestamp.hour < 6,
        unknown_domain=unknown_domain,
        bulk_access=count >= 25,
        unusual_access_volume=unusual_access_volume,
        repeated_failed_auth=repeated_failed_auth,
        privilege_escalation=privilege_escalation,
        sensitive_data_export=sensitive_data_export,
    )
    # Attach up to 5 observable correlated alert IDs (never ground-truth attack_chain_id).
    flags.correlated_alert_ids = [a.alert_id for a in prior[:5]]
    flags.attack_chain_correlation = bool(prior)
    patterns = [f"{name} observed; requires analyst review" for name in flags.triggered]
    if prompt_injection_detected or indicator_tags:
        tag_str = ", ".join(sorted(indicator_tags)) or "prompt_injection_detected"
        patterns.append(f"chatbot_security_indicators ({tag_str}) observed; requires analyst review")
    flags.suspicious_patterns = patterns
    return flags
