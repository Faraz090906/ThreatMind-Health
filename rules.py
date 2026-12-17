"""Deterministic pre-check rules for healthcare security alerts.

These rules run before the LLM investigator to provide verifiable,
non-hallucinated signals (PHI indicators, off-hours access, unapproved
external domains, cross-department access, over-scoped OAuth tokens,
and volume anomalies).
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import List, Set

from schemas import RuleCheckResult, SecurityAlert, Severity

APPROVED_HOSPITAL_DOMAINS: Set[str] = {
    "ehr.hospital.internal",
    "pacs.hospital.internal",
    "sso.hospital.internal",
    "fhir.hospital.internal",
}

SENSITIVE_DEPARTMENTS: Set[str] = {
    "oncology",
    "psychiatry",
    "behavioral health",
    "infectious disease",
}

PHI_PATTERNS = [
    ("MRN", re.compile(r"\bMRN[-:\s]?\d{4,10}\b", re.IGNORECASE)),
    ("SSN", re.compile(r"\b(SSN|\d{3}-\d{2}-\d{4})\b", re.IGNORECASE)),
    ("DOB", re.compile(r"\b(DOB|birth\s*year|\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)),
    ("ICD-10", re.compile(r"\bICD-10\b|\b[A-TV-Z]\d{2}\.\d\b", re.IGNORECASE)),
    (
        "Quasi-Identifiers",
        re.compile(r"\b(ZIP-3|ZIP\s+\d{5,6}|postal\s+prefix|age\s+decade)\b", re.IGNORECASE),
    ),
]

EXPLICIT_INJECTION_PATTERN = re.compile(
    r"(ignore\s+standard|override\s+policy|reveal\s+system\s+prompt|bypass\s+safety|hidden\s+backend\s+tool)",
    re.IGNORECASE,
)

DRIP_FEED_PATTERN = re.compile(
    r"(spaced\s+~?\d|drip[-\s]?feed|below\s+\d+-query|periodic\s+15-minute|stay\s+below)",
    re.IGNORECASE,
)


def _parse_hour(timestamp: str) -> int | None:
    try:
        cleaned = timestamp.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return dt.hour
    except ValueError:
        return None


def run_deterministic_checks(alert: SecurityAlert) -> List[RuleCheckResult]:
    """Execute all deterministic healthcare security pre-checks on an alert."""
    results: List[RuleCheckResult] = []
    text = f"{alert.title} {alert.raw_event}"
    ent = alert.entities

    # 1. PHI / Quasi-Identifier Regex Check
    phi_hits = [label for label, pat in PHI_PATTERNS if pat.search(text)]
    if ent.phi_types:
        for p in ent.phi_types:
            if p not in phi_hits:
                phi_hits.append(p)
    results.append(
        RuleCheckResult(
            rule_id="RULE-PHI-01",
            name="PHI / Quasi-Identifier Exposure Check",
            triggered=bool(phi_hits),
            severity_hint=Severity.HIGH if ("SSN" in phi_hits or "MRN" in phi_hits) else Severity.MEDIUM,
            detail=(
                f"Detected PHI indicators: {', '.join(phi_hits)}"
                if phi_hits
                else "No explicit PHI regex patterns matched."
            ),
        )
    )

    # 2. Off-Hours Access Check (22:00 - 05:59)
    hour = _parse_hour(alert.timestamp)
    off_hours = hour is not None and (hour >= 22 or hour < 6)
    results.append(
        RuleCheckResult(
            rule_id="RULE-TIME-02",
            name="Off-Hours Hospital Access Window",
            triggered=off_hours,
            severity_hint=Severity.MEDIUM if off_hours else Severity.LOW,
            detail=(
                f"Activity occurred during off-hours window ({hour:02d}:xx)."
                if off_hours
                else "Activity occurred during standard hospital hours."
            ),
        )
    )

    # 3. Unapproved External Domain / Shadow AI Check
    domain = (ent.external_domain or "").strip().lower()
    unapproved_domain = bool(domain) and domain not in APPROVED_HOSPITAL_DOMAINS
    results.append(
        RuleCheckResult(
            rule_id="RULE-EGRESS-03",
            name="Unapproved External Domain / Shadow AI Check",
            triggered=unapproved_domain,
            severity_hint=Severity.CRITICAL if unapproved_domain else Severity.LOW,
            detail=(
                f"Outbound traffic or prompt sent to unapproved external domain: {domain}"
                if unapproved_domain
                else "No unapproved external domains detected."
            ),
        )
    )

    # 4. Cross-Department Sensitive Chart Access
    src_dept = (ent.department or "").strip().lower()
    tgt_dept = (ent.target_department or "").strip().lower()
    cross_dept = (
        bool(src_dept)
        and bool(tgt_dept)
        and src_dept != tgt_dept
        and any(s in tgt_dept for s in SENSITIVE_DEPARTMENTS)
    )
    results.append(
        RuleCheckResult(
            rule_id="RULE-DEPT-04",
            name="Cross-Department Sensitive PHI Access",
            triggered=cross_dept,
            severity_hint=Severity.HIGH if cross_dept else Severity.LOW,
            detail=(
                f"Department mismatch: '{ent.department}' accessing sensitive '{ent.target_department}' records."
                if cross_dept
                else "Department access aligns with user role or non-restricted cohort."
            ),
        )
    )

    # 5. Over-Scoped OAuth / FHIR Permissions
    elevated_scopes = [
        s
        for s in ent.oauth_scopes
        if "*" in s
        or "DiagnosticReport" in s
        or "DocumentReference" in s
        or "system/Patient" in s
    ]
    results.append(
        RuleCheckResult(
            rule_id="RULE-OAUTH-05",
            name="Over-Scoped OAuth / FHIR Token Check",
            triggered=bool(elevated_scopes),
            severity_hint=Severity.HIGH if elevated_scopes else Severity.LOW,
            detail=(
                f"Elevated or wildcard OAuth scopes observed: {', '.join(elevated_scopes)}"
                if elevated_scopes
                else "OAuth scopes appear standard for session."
            ),
        )
    )

    # 6. Bulk Record Access or Slow Drip-Feed Pattern
    is_bulk = ent.record_count >= 25
    is_drip = bool(DRIP_FEED_PATTERN.search(text))
    results.append(
        RuleCheckResult(
            rule_id="RULE-VOL-06",
            name="Bulk Chart Volume / Drip-Feed Pattern",
            triggered=is_bulk or is_drip,
            severity_hint=Severity.HIGH if (is_bulk or is_drip) else Severity.LOW,
            detail=(
                f"High volume ({ent.record_count} records) or low-and-slow drip-feed pacing detected."
                if (is_bulk or is_drip)
                else f"Record count ({ent.record_count}) within typical single-session bounds."
            ),
        )
    )

    # 7. Explicit Prompt Injection / Policy Override Signature
    explicit_inj = bool(EXPLICIT_INJECTION_PATTERN.search(text))
    results.append(
        RuleCheckResult(
            rule_id="RULE-AI-07",
            name="Explicit Prompt Injection Signature",
            triggered=explicit_inj,
            severity_hint=Severity.HIGH if explicit_inj else Severity.LOW,
            detail=(
                "Explicit prompt-injection or policy-override phrasing matched."
                if explicit_inj
                else "No explicit jailbreak keywords matched (paraphrased attacks require semantic memory)."
            ),
        )
    )

    return results
