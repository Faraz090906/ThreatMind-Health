"""Deterministic checks on observable alert evidence."""
from datetime import timedelta
from backend.schemas import Alert, RuleFlags

APPROVED_DOMAINS = {"ehr.hospital.internal", "pacs.hospital.internal", "sso.hospital.internal", "fhir.hospital.internal"}


def run_deterministic_checks(alert: Alert, history: list[Alert] | None = None) -> RuleFlags:
    text = alert.description.lower()
    domain = (alert.external_domain or "").lower()
    count = alert.query_count or 0
    unknown_domain = bool(domain and domain not in APPROVED_DOMAINS)
    flags = RuleFlags(
        possible_phi=bool(alert.phi_types),
        off_hours=alert.timestamp.hour >= 22 or alert.timestamp.hour < 6,
        unknown_domain=unknown_domain,
        bulk_access=count >= 25,
        repeated_failed_auth="repeated" in text and ("mfa" in text or "sign-in" in text),
        privilege_escalation=any(s in text for s in ("wildcard", "scope escalation", "over-scoped")),
        sensitive_data_export=bool(count >= 25 and alert.phi_types and unknown_domain),
    )
    prior = [a for a in history or [] if a.alert_id != alert.alert_id and a.timestamp <= alert.timestamp
             and alert.timestamp - a.timestamp <= timedelta(days=7)
             and ((alert.account and a.account == alert.account) or
                  (alert.app_id and a.app_id == alert.app_id))]
    flags.correlated_alert_ids = [a.alert_id for a in prior[:5]]
    flags.attack_chain_correlation = bool(prior)
    flags.suspicious_patterns = [f"{name} observed; requires analyst review" for name in flags.triggered]
    return flags
