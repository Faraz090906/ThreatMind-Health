"""Deterministic checks on observable alert evidence.

These rules run BEFORE the LLM investigator and evaluate strictly observable facts
(no ground-truth dataset labels, no inferred intent). Any triggered flag serves as
transparent evidence for human analysts and downstream Hindsight comparison.
"""
from datetime import timedelta
from backend.schemas import Alert, RuleFlags

# Approved internal hospital hosts and allowlisted synthetic partner integration domains.
# Any external destination outside this set raises the `unknown_domain` deterministic flag.
APPROVED_DOMAINS = {
    "ehr.hospital.internal",
    "pacs.hospital.internal",
    "sso.hospital.internal",
    "fhir.hospital.internal",
    "lab-partner.hospital.local",
    "pharmacy-sync.hospital.local",
}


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

    # Check destination allowlist and volume thresholds on the current event.
    domain = (alert.external_domain or str(meta.get("destination") or "")).lower()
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
    # Count distinct patient/resource references touched within the last 24 hours to spot enumeration.
    distinct_resources = {
        str((a.metadata or {}).get("resource_ref") or (a.metadata or {}).get("resource_reference") or "").strip()
        for a in same_account_prior
        if alert.timestamp - a.timestamp <= timedelta(hours=24)
    }
    if resource_ref:
        distinct_resources.add(resource_ref)
    distinct_resources.discard("")

    # Surface-specific deterministic indicators (facts only; never proof of malicious intent).
    unauthorized_access = bool(
        (outcome == "denied" and event_type != "login")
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
        or len(distinct_resources) >= 3
    )
    privilege_escalation = bool(
        any(s in text for s in ("wildcard", "scope escalation", "over-scoped", "prompt injection"))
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
    flags.suspicious_patterns = [f"{name} observed; requires analyst review" for name in flags.triggered]
    return flags
