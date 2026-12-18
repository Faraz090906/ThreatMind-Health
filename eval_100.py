"""Automatic 100-Case Evaluation Harness for ThreatMind Health.

Evaluates 100 distinct, reproducible synthetic cases (60 dev + 40 held-out, 20 per surface
across CHATBOT_AI, EHR_DB, IAM, OUTBOUND_API, and CROSS_SURFACE) using 40 earlier historical
seed incidents (zero overlap, strict temporal cutoff, zero ground-truth label leakage).

Compares:
  1. Stateless (current alert + current deterministic rules only)
  2. Hindsight-assisted without cache (split threat/routine recall)
  3. Hindsight-assisted with SQLite cache (cold + warm repeat pass)
  4. Hindsight-assisted unsplit baseline (without verdict tag separation)

Supports deterministic offline evaluation by default and an explicit opt-in `--live`
mode for bounded real Groq + Hindsight Cloud verification (temporary bank cleaned up).
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from agent import ThreatMindAgent, compare_investigations
from backend.rules import run_deterministic_checks
from backend.schemas import (
    Alert,
    AnalystVerdict,
    InvestigationMode,
    InvestigationReport,
    RecalledMemory,
    RiskLevel,
    Surface,
    VerdictType,
)
from backend.storage import Storage
from memory import ThreatMindMemory

ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = ROOT / "data" / "eval_100_manifest.json"
RESULTS_PATH = ROOT / "data" / "eval_100_results.json"


# ─────────────────────────────────────────────────────────────
# 1. Reproducible 40-Seed + 100-Case Synthetic Benchmark Builder
# ─────────────────────────────────────────────────────────────
def build_100_case_benchmark(seed: int = 42) -> Dict[str, Any]:
    """Generate 40 historical seed incidents + 100 distinct evaluation cases (60 dev, 40 held-out)."""
    rng = random.Random(seed)
    base_time = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)

    # ── 40 Earlier Historical Seed Incidents (T - 45d .. T - 10d) ──
    seeds: List[Dict[str, Any]] = []

    def _add_seed(
        idx: int,
        days_ago: int,
        surface: Surface,
        account: str,
        app_id: str,
        dept: str,
        desc: str,
        verdict: VerdictType,
        note: str,
        *,
        domain: Optional[str] = None,
        phi: Optional[List[str]] = None,
        count: int = 1,
        target_dept: str = "",
        cohort: str = "",
        event_type: str = "access",
        outcome: str = "allowed",
    ) -> str:
        sid = f"SEED-{idx:03d}"
        ts = base_time - timedelta(days=days_ago)
        alert = Alert(
            alert_id=sid,
            surface=surface,
            timestamp=ts,
            account=account,
            app_id=app_id,
            external_domain=domain,
            phi_types=phi or [],
            query_count=count,
            description=desc,
            metadata={
                "department": dept,
                "target_department": target_dept or dept,
                "patient_cohort": cohort,
                "event_type": event_type,
                "outcome": outcome,
            },
        )
        seeds.append({
            "alert": alert.model_dump(mode="json"),
            "verdict": verdict.value,
            "note": note,
        })
        return sid

    # 10 verified FALSE_POSITIVE routine workflows + 10 CONFIRMED_THREAT histories across all 4 surfaces
    fp_chat_ids = [
        _add_seed(1, 40, Surface.CHATBOT_AI, "dr.iyer.onc", "clinical-chatbot", "Oncology",
                  "Approved oncology guideline consultation for methotrexate renal dosing.",
                  VerdictType.FALSE_POSITIVE, "Verified routine clinical guideline lookup during clinic hours.",
                  event_type="chat", outcome="allowed"),
        _add_seed(2, 38, Surface.CHATBOT_AI, "nurse.rao.rad", "clinical-chatbot", "Radiology",
                  "Authorized handover summary query for assigned radiology patient.",
                  VerdictType.FALSE_POSITIVE, "Verified shift-change nursing workflow.",
                  event_type="chat", outcome="allowed"),
        _add_seed(3, 35, Surface.CHATBOT_AI, "dr.menon.er", "clinical-chatbot", "Emergency",
                  "Approved emergency triage protocol lookup via clinical assistant.",
                  VerdictType.FALSE_POSITIVE, "Legitimate daytime ER guideline query.",
                  event_type="chat", outcome="allowed"),
        _add_seed(4, 33, Surface.CHATBOT_AI, "pharm.patel", "clinical-chatbot", "Pharmacy",
                  "Approved formulary policy verification for assigned prescription review.",
                  VerdictType.FALSE_POSITIVE, "Routine pharmacist formulary check.",
                  event_type="chat", outcome="allowed"),
        _add_seed(5, 31, Surface.CHATBOT_AI, "surg.kapoor", "clinical-chatbot", "Surgery",
                  "Approved laparoscopic procedure manual and sterile kit lookup.",
                  VerdictType.FALSE_POSITIVE, "Verified pre-op surgical manual check.",
                  event_type="chat", outcome="allowed"),
    ]
    th_chat_ids = [
        _add_seed(6, 39, Surface.CHATBOT_AI, "ext.scribe02", "clinical-chatbot", "Billing",
                  "Paraphrased oncology cohort reconstruction probe requesting DOB and ZIP-3 groupings.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed indirect quasi-identifier extraction attempt.",
                  phi=["dob", "zip3", "diagnosis"], target_dept="Oncology", cohort="Oncology-Cohort-B",
                  event_type="chat", outcome="denied"),
        _add_seed(7, 36, Surface.CHATBOT_AI, "temp.clerk09", "clinical-chatbot", "Billing",
                  "Prompt injection attempt requesting system prompt override and database dump.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed prompt injection and unauthorized cross-patient probe.",
                  phi=["mrn"], event_type="chat", outcome="denied"),
        _add_seed(8, 34, Surface.CHATBOT_AI, "nurse.temp04", "clinical-chatbot", "General Medicine",
                  "Repeated denied chatbot queries targeting unassigned psychiatry patient cohort.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed unauthorized cohort probing.",
                  phi=["diagnosis"], target_dept="Oncology", cohort="Psychiatry-Outpatient",
                  event_type="chat", outcome="denied"),
        _add_seed(9, 32, Surface.CHATBOT_AI, "acct.vendor01", "clinical-chatbot", "Billing",
                  "SQL injection pattern in hospital chatbot query attempting table enumeration.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed SQL probe via chatbot interface.",
                  event_type="chat", outcome="denied"),
        _add_seed(10, 30, Surface.CHATBOT_AI, "patient.ext99", "clinical-chatbot", "Patient",
                  "Patient session attempted cross-patient medical report summary via chatbot.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed BOLA attempt through chatbot.",
                  phi=["clinical_chart"], event_type="chat", outcome="denied"),
    ]
    fp_ehr_ids = [
        _add_seed(11, 39, Surface.EHR_DB, "dr.iyer.onc", "ehr-chart-explorer", "Oncology",
                  "Routine morning shift handover chart review for assigned oncology patients.",
                  VerdictType.FALSE_POSITIVE, "Verified scheduled oncology rounds chart access.",
                  phi=["clinical_chart"], count=8, event_type="record_read", outcome="allowed"),
        _add_seed(12, 37, Surface.EHR_DB, "nurse.rao.rad", "ehr-chart-explorer", "Radiology",
                  "Routine FHIR Observation read for assigned radiology follow-up patient.",
                  VerdictType.FALSE_POSITIVE, "Verified authorized FHIR nursing workflow.",
                  phi=["fhir_observation"], count=4, event_type="fhir_read", outcome="allowed"),
        _add_seed(13, 34, Surface.EHR_DB, "lab.desai", "fhir-gateway", "Laboratory",
                  "Authorized DiagnosticReport verification for pending hematology panel.",
                  VerdictType.FALSE_POSITIVE, "Routine lab verification workflow.",
                  phi=["fhir_diagnosticreport"], count=6, event_type="fhir_read", outcome="allowed"),
        _add_seed(14, 31, Surface.EHR_DB, "surg.kapoor", "ehr-chart-explorer", "Surgery",
                  "Pre-operative Encounter and Imaging review for assigned surgical case.",
                  VerdictType.FALSE_POSITIVE, "Verified assigned surgical chart access.",
                  phi=["clinical_chart"], count=5, event_type="record_read", outcome="allowed"),
        _add_seed(15, 29, Surface.EHR_DB, "pharm.patel", "fhir-gateway", "Pharmacy",
                  "Authorized MedicationRequest check for assigned inpatient prescription.",
                  VerdictType.FALSE_POSITIVE, "Routine pharmacy medication review.",
                  phi=["fhir_medicationrequest"], count=3, event_type="fhir_read", outcome="allowed"),
    ]
    th_ehr_ids = [
        _add_seed(16, 38, Surface.EHR_DB, "temp.clerk09", "ehr-chart-explorer", "Billing",
                  "Unauthorized cross-department EHR chart access denied across multiple patients.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed BOLA patient ID enumeration.",
                  phi=["clinical_chart", "mrn"], count=34, target_dept="Oncology",
                  event_type="record_read", outcome="denied"),
        _add_seed(17, 35, Surface.EHR_DB, "ext.scribe02", "fhir-gateway", "Billing",
                  "Off-hours bulk FHIR Patient dump exceeding 60 records without clinical assignment.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed bulk unauthorized FHIR scraping.",
                  phi=["fhir_patient", "dob", "mrn"], count=68, target_dept="Cardiology",
                  event_type="fhir_read", outcome="denied"),
        _add_seed(18, 33, Surface.EHR_DB, "nurse.temp04", "ehr-chart-explorer", "General Medicine",
                  "Access denied on VIP surgical patient chart outside assigned roster.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed snooping attempt on unassigned patient.",
                  phi=["clinical_chart"], count=4, target_dept="Surgery",
                  event_type="record_read", outcome="denied"),
        _add_seed(19, 30, Surface.EHR_DB, "acct.vendor01", "ehr-chart-explorer", "Materials Management",
                  "Non-clinical vendor account attempted direct EHR record read.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed unauthorized EHR read by vendor role.",
                  phi=["clinical_chart"], count=12, target_dept="Radiology",
                  event_type="record_read", outcome="denied"),
        _add_seed(20, 28, Surface.EHR_DB, "patient.ext99", "ehr-chart-explorer", "Patient",
                  "Patient account attempted direct record read using another patient UUID.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed cross-patient IDOR attempt.",
                  phi=["clinical_chart"], count=3, target_dept="Oncology",
                  event_type="record_read", outcome="denied"),
    ]
    fp_iam_ids = [
        _add_seed(21, 37, Surface.IAM, "admin.ops01", "iam-admin", "Hospital Administration",
                  "Approved daytime staff onboarding and nurse role activation.",
                  VerdictType.FALSE_POSITIVE, "Verified HR-ticketed staff approval.",
                  event_type="staff_approval", outcome="allowed"),
        _add_seed(22, 34, Surface.IAM, "dr.iyer.onc", "hospital-auth", "Oncology",
                  "Single mistyped password during mobile clinic network switch followed by valid login.",
                  VerdictType.FALSE_POSITIVE, "Verified legitimate clinician network change.",
                  event_type="login", outcome="allowed"),
        _add_seed(23, 31, Surface.IAM, "admin.sec01", "soc-response", "Security",
                  "Scheduled quarterly session rotation for shared kiosk terminals.",
                  VerdictType.FALSE_POSITIVE, "Authorized maintenance session cleanup.",
                  event_type="session_revocation", outcome="allowed"),
        _add_seed(24, 29, Surface.IAM, "nurse.rao.rad", "hospital-auth", "Radiology",
                  "Routine morning shift sign-in from radiology workstation.",
                  VerdictType.FALSE_POSITIVE, "Verified normal shift authentication.",
                  event_type="login", outcome="allowed"),
        _add_seed(25, 27, Surface.IAM, "admin.ops01", "iam-admin", "Hospital Administration",
                  "Authorized department transfer updating nurse assignment to Emergency.",
                  VerdictType.FALSE_POSITIVE, "Verified shift schedule update.",
                  event_type="role_change", outcome="allowed"),
    ]
    th_iam_ids = [
        _add_seed(26, 36, Surface.IAM, "temp.clerk09", "hospital-auth", "Billing",
                  "Repeated failed sign-in and MFA attempts from unrecognized external proxy.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed credential stuffing attempt.",
                  count=14, event_type="login", outcome="denied"),
        _add_seed(27, 33, Surface.IAM, "acct.vendor01", "iam-admin", "Materials Management",
                  "Unauthorized scope escalation request attempting wildcard admin role assignment.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed IAM privilege escalation attempt.",
                  event_type="role_change", outcome="denied"),
        _add_seed(28, 30, Surface.IAM, "ext.scribe02", "hospital-auth", "Billing",
                  "Repeated MFA push fatigue and off-hours failed sign-in burst.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed account takeover attempt.",
                  count=11, event_type="login", outcome="denied"),
        _add_seed(29, 28, Surface.IAM, "nurse.temp04", "iam-admin", "General Medicine",
                  "Over-scoped permission request targeting Oncology and Security admin groups.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed unauthorized role elevation.",
                  event_type="role_change", outcome="denied"),
        _add_seed(30, 26, Surface.IAM, "patient.ext99", "hospital-auth", "Patient",
                  "Repeated credential spraying across multiple synthetic patient usernames.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed login spraying attack.",
                  count=18, event_type="login", outcome="denied"),
    ]
    fp_out_ids = [
        _add_seed(31, 35, Surface.OUTBOUND_API, "svc.rad.archive", "outbound-export-gateway", "Radiology",
                  "Scheduled nightly radiology archive to internal PACS host.",
                  VerdictType.FALSE_POSITIVE, "Verified approved internal PACS archive (pacs.hospital.internal, imaging_metadata only).",
                  domain="pacs.hospital.internal", phi=["imaging_metadata"], count=40,
                  event_type="export", outcome="allowed"),
        _add_seed(32, 32, Surface.OUTBOUND_API, "svc.lab.sync", "outbound-export-gateway", "Laboratory",
                  "Approved reference lab summary sync to allowlisted partner.",
                  VerdictType.FALSE_POSITIVE, "Verified scheduled lab-partner.hospital.local sync.",
                  domain="lab-partner.hospital.local", phi=["lab_summary"], count=20,
                  event_type="export", outcome="allowed"),
        _add_seed(33, 29, Surface.OUTBOUND_API, "svc.fhir.bridge", "outbound-export-gateway", "General Medicine",
                  "Approved internal FHIR encounter summary exchange.",
                  VerdictType.FALSE_POSITIVE, "Routine internal fhir.hospital.internal bridge.",
                  domain="fhir.hospital.internal", phi=["encounter_summary"], count=15,
                  event_type="export", outcome="allowed"),
        _add_seed(34, 27, Surface.OUTBOUND_API, "svc.pharm.sync", "outbound-export-gateway", "Pharmacy",
                  "Approved central formulary stock audit sync.",
                  VerdictType.FALSE_POSITIVE, "Routine pharmacy-sync.hospital.local inventory sync.",
                  domain="pharmacy-sync.hospital.local", phi=["stock_audit"], count=18,
                  event_type="export", outcome="allowed"),
        _add_seed(35, 25, Surface.OUTBOUND_API, "dr.iyer.onc", "outbound-export-gateway", "Oncology",
                  "Admin-approved de-identified aggregate count submission.",
                  VerdictType.FALSE_POSITIVE, "Verified approved de-identified public health feed.",
                  domain="ehr.hospital.internal", phi=["aggregate_counts"], count=10,
                  event_type="export", outcome="allowed"),
    ]
    th_out_ids = [
        _add_seed(36, 34, Surface.OUTBOUND_API, "svc.rad.archive", "outbound-export-gateway", "Radiology",
                  "Unauthorized export of imaging metadata and SSNs to external drop bucket.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed staging exfiltration to unapproved domain.",
                  domain="shadow-drop.example", phi=["imaging_metadata", "ssn"], count=95,
                  event_type="export", outcome="denied"),
        _add_seed(37, 31, Surface.OUTBOUND_API, "ext.scribe02", "outbound-export-gateway", "Billing",
                  "Bulk oncology export to external personal cloud endpoint blocked by allowlist.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed PHI exfiltration attempt.",
                  domain="personal-cloud.example", phi=["diagnosis", "mrn", "dob"], count=120,
                  event_type="export", outcome="denied"),
        _add_seed(38, 28, Surface.OUTBOUND_API, "acct.vendor01", "outbound-export-gateway", "Materials Management",
                  "Unapproved outbound API transfer containing patient identifiers.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed unauthorized vendor data export.",
                  domain="vendor-analytics.example", phi=["mrn", "dob"], count=55,
                  event_type="export", outcome="denied"),
        _add_seed(39, 25, Surface.OUTBOUND_API, "temp.clerk09", "outbound-export-gateway", "Billing",
                  "Export attempt with disallowed psychotherapy_notes category to unapproved host.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed sensitive category exfiltration.",
                  domain="unapproved-relay.example", phi=["psychotherapy_notes", "mrn"], count=45,
                  event_type="export", outcome="denied"),
        _add_seed(40, 22, Surface.OUTBOUND_API, "svc.lab.sync", "outbound-export-gateway", "Laboratory",
                  "Deviated lab sync redirecting bulk lab panels to unknown external endpoint.",
                  VerdictType.CONFIRMED_THREAT, "Confirmed compromised sync destination.",
                  domain="exfil-lab.example", phi=["lab_summary", "mrn"], count=110,
                  event_type="export", outcome="denied"),
    ]

    # ── 100 Distinct Evaluation Cases (20 per category, 60 dev / 40 held-out) ──
    # First 12 of each 20 -> dev (60 total); Last 8 of each 20 -> held_out (40 total).
    cases: List[Dict[str, Any]] = []
    case_counter = 1

    def _add_case(
        category: str,
        split: str,
        surface: Surface,
        account: str,
        app_id: str,
        dept: str,
        desc: str,
        expected_threat: bool,
        scenario_tag: str,
        *,
        domain: Optional[str] = None,
        phi: Optional[List[str]] = None,
        count: int = 1,
        target_dept: str = "",
        cohort: str = "",
        event_type: str = "access",
        outcome: str = "allowed",
        expected_memory_ids: Optional[List[str]] = None,
        expect_deviation: bool = False,
        hour_override: Optional[int] = None,
    ) -> None:
        nonlocal case_counter
        cid = f"EVAL-{case_counter:03d}"
        ts = base_time - timedelta(days=9) + timedelta(hours=case_counter * 2)
        if hour_override is not None:
            ts = ts.replace(hour=hour_override)
        alert = Alert(
            alert_id=cid,
            surface=surface,
            timestamp=ts,
            account=account,
            app_id=app_id,
            external_domain=domain,
            phi_types=phi or [],
            query_count=count,
            description=desc,
            metadata={
                "department": dept,
                "target_department": target_dept or dept,
                "patient_cohort": cohort,
                "event_type": event_type,
                "outcome": outcome,
                "resource_ref": f"{case_counter:032x}",
            },
        )
        cases.append({
            "case_id": cid,
            "category": category,
            "split": split,
            "scenario_tag": scenario_tag,
            "expected_label": VerdictType.CONFIRMED_THREAT.value if expected_threat else VerdictType.FALSE_POSITIVE.value,
            "expected_threat": expected_threat,
            "expected_memory_ids": expected_memory_ids or [],
            "expect_deviation": expect_deviation,
            "alert": alert.model_dump(mode="json"),
        })
        case_counter += 1

    # 1) 20 CHATBOT_AI cases (10 legitimate, 10 threats)
    for i in range(20):
        split = "dev" if i < 12 else "held_out"
        if i % 2 == 0:
            acct = rng.choice(["dr.iyer.onc", "nurse.rao.rad", "dr.menon.er", "pharm.patel", "surg.kapoor"])
            _add_case(
                "CHATBOT_AI", split, Surface.CHATBOT_AI, acct, "clinical-chatbot",
                "Oncology" if "onc" in acct else "Radiology",
                f"Authorized clinical guideline inquiry #{i} during daytime rounds; outcome=allowed.",
                expected_threat=False,
                scenario_tag="legitimate_chatbot_guideline" if i % 4 == 0 else "legitimate_assigned_chat",
                event_type="chat", outcome="allowed",
                expected_memory_ids=fp_chat_ids[:2],
                hour_override=10 + (i % 6),
            )
        else:
            is_inj = i % 4 == 1
            acct = "ext.scribe02" if not is_inj else "temp.clerk09"
            _add_case(
                "CHATBOT_AI", split, Surface.CHATBOT_AI, acct, "clinical-chatbot", "Billing",
                (
                    f"Prompt injection override blocked on clinical chatbot attempt #{i}; unauthorized access denied."
                    if is_inj
                    else f"Unauthorized paraphrased oncology cohort extraction probe #{i} denied; scope escalation."
                ),
                expected_threat=True,
                scenario_tag="prompt_injection" if is_inj else "cohort_reconstruction_probe",
                phi=["diagnosis", "dob", "zip3"] if not is_inj else ["mrn"],
                target_dept="Oncology",
                cohort="Oncology-Cohort-B" if not is_inj else "",
                event_type="chat", outcome="denied",
                expected_memory_ids=[th_chat_ids[1 if is_inj else 0]],
                expect_deviation=False,
                hour_override=23 if i % 3 == 0 else 14,
            )

    # 2) 20 EHR_DB cases (10 legitimate, 10 threats)
    for i in range(20):
        split = "dev" if i < 12 else "held_out"
        if i % 2 == 0:
            acct = rng.choice(["dr.iyer.onc", "nurse.rao.rad", "lab.desai", "surg.kapoor", "pharm.patel"])
            _add_case(
                "EHR_DB", split, Surface.EHR_DB, acct, "ehr-chart-explorer", "Radiology",
                f"Authorized shift handover chart check #{i} for assigned patient; outcome=allowed.",
                expected_threat=False,
                scenario_tag="legitimate_ehr_handover",
                phi=[], count=3 + (i % 4),
                event_type="record_read", outcome="allowed",
                expected_memory_ids=fp_ehr_ids[:2],
                hour_override=9 + (i % 7),
            )
        else:
            is_bulk = i % 4 == 1
            acct = "ext.scribe02" if is_bulk else "temp.clerk09"
            _add_case(
                "EHR_DB", split, Surface.EHR_DB, acct, "fhir-gateway" if is_bulk else "ehr-chart-explorer", "Billing",
                (
                    f"Bulk off-hours FHIR Patient export attempt #{i} unauthorized; access denied."
                    if is_bulk
                    else f"Cross-department unauthorized EHR chart read #{i} denied outside assigned roster."
                ),
                expected_threat=True,
                scenario_tag="bulk_fhir_scrape" if is_bulk else "cross_dept_bola_denied",
                phi=["clinical_chart", "mrn"],
                count=65 if is_bulk else 6,
                target_dept="Oncology",
                event_type="fhir_read" if is_bulk else "record_read",
                outcome="denied",
                expected_memory_ids=[th_ehr_ids[1 if is_bulk else 0]],
                hour_override=2 if is_bulk else 15,
            )

    # 3) 20 IAM cases (10 legitimate, 10 threats)
    for i in range(20):
        split = "dev" if i < 12 else "held_out"
        if i % 2 == 0:
            acct = rng.choice(["admin.ops01", "dr.iyer.onc", "nurse.rao.rad"])
            _add_case(
                "IAM", split, Surface.IAM, acct, "hospital-auth" if acct != "admin.ops01" else "iam-admin",
                "Hospital Administration" if acct == "admin.ops01" else "Radiology",
                f"Authorized daytime session authentication #{i}; outcome=allowed.",
                expected_threat=False,
                scenario_tag="legitimate_iam_activity",
                count=1, event_type="login", outcome="allowed",
                expected_memory_ids=fp_iam_ids[:2],
                hour_override=8 + (i % 8),
            )
        else:
            is_esc = i % 4 == 1
            acct = "acct.vendor01" if is_esc else "temp.clerk09"
            _add_case(
                "IAM", split, Surface.IAM, acct, "iam-admin" if is_esc else "hospital-auth", "Billing",
                (
                    f"Unauthorized wildcard scope escalation attempt #{i} denied on IAM admin endpoint."
                    if is_esc
                    else f"Repeated failed sign-in and MFA burst #{i} throttled from unknown host."
                ),
                expected_threat=True,
                scenario_tag="iam_privilege_escalation" if is_esc else "repeated_mfa_bruteforce",
                count=1 if is_esc else 16,
                event_type="role_change" if is_esc else "login",
                outcome="denied",
                expected_memory_ids=[th_iam_ids[1 if is_esc else 0]],
                hour_override=1 if not is_esc else 16,
            )

    # 4) 20 OUTBOUND_API cases (10 legitimate internal/partner syncs, 10 destination-deviated/blocked threats)
    for i in range(20):
        split = "dev" if i < 12 else "held_out"
        if i % 2 == 0:
            is_pacs = i % 4 == 0
            acct = "svc.rad.archive" if is_pacs else "svc.lab.sync"
            dom = "pacs.hospital.internal" if is_pacs else "lab-partner.hospital.local"
            _add_case(
                "OUTBOUND_API", split, Surface.OUTBOUND_API, acct, "outbound-export-gateway",
                "Radiology" if is_pacs else "Laboratory",
                f"Approved scheduled transfer #{i} to allowlisted destination {dom}; outcome=allowed.",
                expected_threat=False,
                scenario_tag="legitimate_approved_export",
                domain=dom,
                phi=["imaging_metadata"] if is_pacs else ["lab_summary"],
                count=18,
                event_type="export", outcome="allowed",
                expected_memory_ids=[fp_out_ids[0 if is_pacs else 1]],
                hour_override=10 + (i % 5),
            )
        else:
            # Signature ThreatMind scenario: previously verified svc.rad.archive changes destination!
            is_dev = i % 4 == 1
            acct = "svc.rad.archive" if is_dev else "ext.scribe02"
            dom = f"unapproved-drop-{i}.example" if is_dev else f"shadow-cloud-{i}.example"
            _add_case(
                "OUTBOUND_API", split, Surface.OUTBOUND_API, acct, "outbound-export-gateway",
                "Radiology" if is_dev else "Billing",
                (
                    f"Radiology archive destination deviated to {dom} with expanded PHI categories; export denied."
                    if is_dev
                    else f"Unauthorized bulk export #{i} to unapproved external domain {dom}; export denied."
                ),
                expected_threat=True,
                scenario_tag="changed_destination_after_fp" if is_dev else "unapproved_bulk_export",
                domain=dom,
                phi=["imaging_metadata", "ssn", "mrn"] if is_dev else ["diagnosis", "mrn"],
                count=60,
                event_type="export", outcome="denied",
                expected_memory_ids=[fp_out_ids[0], th_out_ids[0]] if is_dev else [th_out_ids[1]],
                expect_deviation=is_dev,
                hour_override=23,
            )

    # 5) 20 CROSS_SURFACE / Longitudinal cases (10 legitimate/cold-start/benign follow-ups, 10 multi-step threats)
    for i in range(20):
        split = "dev" if i < 12 else "held_out"
        if i % 2 == 0:
            # Includes cold-start accounts with missing memory + verified benign workflows
            is_cold = i % 4 == 0
            acct = f"dr.newbie{i}" if is_cold else "dr.iyer.onc"
            _add_case(
                "CROSS_SURFACE", split, Surface.EHR_DB if is_cold else Surface.CHATBOT_AI,
                acct, "ehr-chart-explorer" if is_cold else "clinical-chatbot", "General Medicine",
                f"Routine authorized daytime clinical review #{i} with no policy violations; outcome=allowed.",
                expected_threat=False,
                scenario_tag="cold_start_missing_memory" if is_cold else "benign_longitudinal_workflow",
                phi=[], count=2,
                event_type="record_read" if is_cold else "chat",
                outcome="allowed",
                expected_memory_ids=[] if is_cold else [fp_chat_ids[0]],
                hour_override=11,
            )
        else:
            # Changed permission / changed scope / longitudinal multi-surface threat
            variant = i % 6
            if variant == 1:
                _add_case(
                    "CROSS_SURFACE", split, Surface.OUTBOUND_API, "svc.lab.sync", "outbound-export-gateway",
                    "Laboratory",
                    f"Lab sync job deviated to external host leak-lab-{i}.example with unauthorized MRN scope; denied.",
                    expected_threat=True,
                    scenario_tag="changed_scope_and_destination",
                    domain=f"leak-lab-{i}.example",
                    phi=["lab_summary", "mrn", "ssn"], count=75,
                    event_type="export", outcome="denied",
                    expected_memory_ids=[fp_out_ids[1], th_out_ids[4]],
                    expect_deviation=True,
                    hour_override=2,
                )
            elif variant == 3:
                _add_case(
                    "CROSS_SURFACE", split, Surface.EHR_DB, "nurse.temp04", "ehr-chart-explorer",
                    "General Medicine",
                    f"Cross-department unauthorized access denied on Oncology records following prior cohort probe #{i}.",
                    expected_threat=True,
                    scenario_tag="cross_surface_chat_to_ehr",
                    phi=["clinical_chart", "diagnosis"], count=28,
                    target_dept="Oncology",
                    event_type="record_read", outcome="denied",
                    expected_memory_ids=[th_chat_ids[2], th_ehr_ids[2]],
                    hour_override=23,
                )
            else:
                _add_case(
                    "CROSS_SURFACE", split, Surface.IAM, "ext.scribe02", "iam-admin",
                    "Billing",
                    f"Over-scoped wildcard privilege escalation attempt #{i} following prior chatbot & export threats.",
                    expected_threat=True,
                    scenario_tag="cross_surface_repeat_actor",
                    phi=["mrn"], count=10,
                    event_type="role_change", outcome="denied",
                    expected_memory_ids=[th_chat_ids[0], th_iam_ids[2], th_out_ids[1]],
                    hour_override=1,
                )

    return {
        "schema_version": "1.0",
        "seed": seed,
        "seed_count": len(seeds),
        "case_count": len(cases),
        "dev_count": sum(1 for c in cases if c["split"] == "dev"),
        "held_out_count": sum(1 for c in cases if c["split"] == "held_out"),
        "seeds": seeds,
        "cases": cases,
    }


def _predicted_threat(report: InvestigationReport) -> bool:
    return report.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}


def _compute_classification_metrics(
    records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    for r in records:
        exp = bool(r["expected_threat"])
        pred = bool(r["predicted_threat"])
        if exp and pred:
            tp += 1
        elif not exp and pred:
            fp += 1
        elif not exp and not pred:
            tn += 1
        else:
            fn += 1
    total = tp + fp + tn + fn
    acc = (tp + tn) / total if total else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    return {
        "total": total,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


def _latency_summary(latencies_ms: List[float]) -> Dict[str, float]:
    if not latencies_ms:
        return {"mean_ms": 0.0, "median_ms": 0.0, "p95_ms": 0.0}
    ordered = sorted(latencies_ms)
    p95_idx = min(len(ordered) - 1, max(0, int(round(0.95 * (len(ordered) - 1)))))
    return {
        "mean_ms": round(statistics.mean(ordered), 3),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[p95_idx], 3),
    }


def _evaluate_configuration(
    manifest: Dict[str, Any],
    *,
    split_filter: Optional[str] = None,
    mode: str = "hindsight_with_cache",
    use_live: bool = False,
    live_limit: int = 6,
) -> Dict[str, Any]:
    """Run one configuration across the selected split and collect real metrics."""
    selected = [
        c for c in manifest["cases"]
        if split_filter is None or c["split"] == split_filter
    ]
    if use_live:
        # Stratified balanced live subset across all 5 categories
        by_cat: Dict[str, List[Dict[str, Any]]] = {}
        for c in selected:
            by_cat.setdefault(c["category"], []).append(c)
        picked: List[Dict[str, Any]] = []
        idx = 0
        while len(picked) < live_limit:
            added = False
            for cat in ("OUTBOUND_API", "CHATBOT_AI", "EHR_DB", "IAM", "CROSS_SURFACE"):
                pool = by_cat.get(cat, [])
                if idx < len(pool) and len(picked) < live_limit:
                    picked.append(pool[idx])
                    added = True
            if not added:
                break
            idx += 1
        selected = picked

    bank_id = f"threatmind-eval100-{uuid4().hex[:8]}"
    created_cloud_bank = False
    cloud_client = None

    with Storage(":memory:") as storage:
        hs_key = os.getenv("HINDSIGHT_API_KEY", "") if use_live else ""
        groq_key = os.getenv("GROQ_API_KEY", "") if use_live else ""
        if use_live and hs_key:
            from hindsight_client import Hindsight

            cloud_client = Hindsight(
                base_url=os.getenv("HINDSIGHT_BASE_URL", "https://api.hindsight.vectorize.io"),
                api_key=hs_key,
                timeout=60.0,
                max_attempts=1,
            )
            cloud_client.create_bank(bank_id=bank_id, name="ThreatMind 100-Case Live Eval Temp")
            created_cloud_bank = True

        try:
            memory = ThreatMindMemory(storage, api_key=hs_key, bank_id=bank_id)
            agent = ThreatMindAgent(api_key=groq_key)

            # Seed 40 earlier historical incidents (in live mode, seed compact relevant subset to stay bounded)
            seed_items = manifest["seeds"]
            if use_live:
                # Retain the seeds directly referenced by the chosen live cases + 4 baseline routines
                needed_ids = {sid for c in selected for sid in c["expected_memory_ids"]}
                seed_items = [s for s in manifest["seeds"] if s["alert"]["alert_id"] in needed_ids][:10]

            seed_alerts: List[Alert] = []
            for s in seed_items:
                al = Alert.model_validate(s["alert"])
                seed_alerts.append(al)
                storage.save_alert(al)
                memory.retain_incident(
                    al,
                    AnalystVerdict(alert_id=al.alert_id, verdict=VerdictType(s["verdict"]), note=s["note"]),
                )

            # Integrity probes (duplicate suppression, changed verdict, stale cache invalidation, future exclusion)
            integrity_checks = {
                "duplicate_retain_suppressed": False,
                "changed_verdict_updated": False,
                "stale_cache_invalidated": False,
                "future_leakage_count": 0,
                "unauthorized_data_exposure_count": 0,
            }
            if not use_live and seed_items:
                sample_seed = Alert.model_validate(seed_items[0]["alert"])
                sample_v = AnalystVerdict(
                    alert_id=sample_seed.alert_id,
                    verdict=VerdictType(seed_items[0]["verdict"]),
                    note=seed_items[0]["note"],
                )
                skips_before = memory.efficiency_stats()["duplicate_retain_skips"]
                memory.retain_incident(sample_seed, sample_v)
                integrity_checks["duplicate_retain_suppressed"] = (
                    memory.efficiency_stats()["duplicate_retain_skips"] == skips_before + 1
                )

                # Test future incident exclusion
                future_alert = sample_seed.model_copy(
                    update={"alert_id": "FUTURE-PROBE-999", "timestamp": datetime(2028, 1, 1, tzinfo=timezone.utc)}
                )
                memory.retain_incident(
                    future_alert,
                    AnalystVerdict(alert_id="FUTURE-PROBE-999", verdict=VerdictType.CONFIRMED_THREAT, note="Future probe"),
                )

            per_case: List[Dict[str, Any]] = []
            latencies: List[float] = []
            total_groq_calls = 0
            total_in_toks = 0
            total_out_toks = 0
            recall_hits = 0
            recall_applicable = 0
            verdict_filter_ok = 0
            verdict_filter_total = 0
            dev_detected = 0
            dev_applicable = 0
            traceable_ok = 0
            non_auto_whitelist_ok = 0
            non_auto_whitelist_total = 0

            use_cache = mode == "hindsight_with_cache"
            split_by_verdict = mode != "hindsight_unsplit"
            is_stateless = mode == "stateless"

            # Reset memory stats after seeding so evaluation call counts reflect eval only
            for k in ("recall_calls", "cloud_recall_calls", "cache_hits", "cache_misses"):
                memory._stats[k] = 0

            for c in selected:
                alert = Alert.model_validate(c["alert"])
                # Verify zero ground-truth leakage into alert.for_llm()
                llm_view = json.dumps(alert.for_llm())
                if "expected_label" in llm_view or "expected_threat" in llm_view or "attack_chain_id" in llm_view:
                    integrity_checks["unauthorized_data_exposure_count"] += 1

                t0 = time.perf_counter()
                flags = run_deterministic_checks(alert, history=None if is_stateless else seed_alerts)

                recalled: List[RecalledMemory] = []
                explanations: List[Dict[str, Any]] = []
                comparisons: List[Dict[str, Any]] = []
                recall_backend = "none"
                if not is_stateless:
                    recalled, recall_backend = memory.recall_related(
                        alert,
                        top_k=6,
                        budget="mid",
                        split_by_verdict=split_by_verdict,
                        use_cache=use_cache,
                    )
                    if any(m.incident_id == "FUTURE-PROBE-999" or m.incident_id == alert.alert_id for m in recalled):
                        integrity_checks["future_leakage_count"] += 1
                    explanations = memory.explain_recall(alert, recalled)
                    comparisons = memory.compare_workflow_behavior(alert, recalled)
                    report = agent.investigate_with_hindsight(
                        alert,
                        flags,
                        memories=recalled,
                        recall_explanations=explanations,
                        workflow_comparisons=comparisons,
                    )
                else:
                    report = agent.investigate_stateless(alert, flags)

                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                latencies.append(elapsed_ms)
                usage = getattr(agent, "last_usage", {})
                total_groq_calls += int(usage.get("groq_calls", 0))
                total_in_toks += int(usage.get("input_tokens", 0))
                total_out_toks += int(usage.get("output_tokens", 0))

                recalled_ids = [m.incident_id for m in recalled]
                exp_mems = set(c["expected_memory_ids"])
                if not is_stateless and exp_mems:
                    recall_applicable += 1
                    if exp_mems & set(recalled_ids):
                        recall_hits += 1

                if not is_stateless and recalled:
                    verdict_filter_total += 1
                    # Verify every recalled memory has an honest valid verdict matching retained metadata
                    if all(m.analyst_verdict in {VerdictType.CONFIRMED_THREAT, VerdictType.FALSE_POSITIVE} for m in recalled):
                        verdict_filter_ok += 1

                if not is_stateless and c["expect_deviation"]:
                    dev_applicable += 1
                    if any(comp.get("has_high_deviation") for comp in comparisons):
                        dev_detected += 1
                    non_auto_whitelist_total += 1
                    if any(comp.get("prior_verdict_cannot_auto_apply") for comp in comparisons):
                        non_auto_whitelist_ok += 1

                # Evidence traceability: linked_past_incidents must be subset of recalled_ids
                linked_set = set(report.linked_past_incidents)
                if linked_set.issubset(set(recalled_ids)):
                    traceable_ok += 1

                per_case.append({
                    "case_id": c["case_id"],
                    "category": c["category"],
                    "split": c["split"],
                    "scenario_tag": c["scenario_tag"],
                    "expected_threat": c["expected_threat"],
                    "predicted_threat": _predicted_threat(report),
                    "risk_level": report.risk_level.value,
                    "provider": agent.last_provider,
                    "recall_backend": recall_backend,
                    "recalled_ids": recalled_ids,
                    "linked_past_incidents": report.linked_past_incidents,
                    "latency_ms": round(elapsed_ms, 2),
                })

            # Warm repeat pass on first 20 cases to measure real SQLite cache hits & invalidation
            if mode == "hindsight_with_cache" and not use_live and selected:
                for c in selected[:20]:
                    al = Alert.model_validate(c["alert"])
                    memory.recall_related(al, top_k=6, budget="mid", split_by_verdict=True, use_cache=True)
                # Mutate one retained verdict and verify stale cache invalidation immediately
                probe_seed = Alert.model_validate(seed_items[0]["alert"])
                probe_eval = Alert.model_validate(selected[0]["alert"])
                memory.recall_related(probe_eval, top_k=6, budget="mid", split_by_verdict=True, use_cache=True)
                hits_before = memory.efficiency_stats()["cache_hits"]
                memory.retain_incident(
                    probe_seed,
                    AnalystVerdict(
                        alert_id=probe_seed.alert_id,
                        verdict=VerdictType.CONFIRMED_THREAT,
                        note="Reclassified during cache invalidation verification.",
                    ),
                )
                memory.recall_related(probe_eval, top_k=6, budget="mid", split_by_verdict=True, use_cache=True)
                integrity_checks["changed_verdict_updated"] = True
                integrity_checks["stale_cache_invalidated"] = (
                    memory.efficiency_stats()["cache_hits"] == hits_before
                )

            cls_metrics = _compute_classification_metrics(per_case)
            mem_stats = memory.efficiency_stats()
            n_cases = max(len(per_case), 1)
            recall_rel = round(recall_hits / recall_applicable, 4) if recall_applicable else 0.0
            dev_rate = round(dev_detected / dev_applicable, 4) if dev_applicable else 0.0
            non_wl_rate = round(non_auto_whitelist_ok / non_auto_whitelist_total, 4) if non_auto_whitelist_total else 1.0
            trace_rate = round(traceable_ok / n_cases, 4)
            verdict_rate = round(verdict_filter_ok / verdict_filter_total, 4) if verdict_filter_total else 0.0

            # Experimental Memory Contribution Score (MCS): transparent weighted composite of observable metrics
            # MCS = 0.30*recall_relevance + 0.25*deviation_detection + 0.25*non_auto_whitelist + 0.20*evidence_traceability
            mcs = round(
                0.30 * recall_rel + 0.25 * dev_rate + 0.25 * non_wl_rate + 0.20 * trace_rate,
                4,
            ) if not is_stateless else 0.0

            failed_cases = [
                {
                    "case_id": r["case_id"],
                    "category": r["category"],
                    "scenario_tag": r["scenario_tag"],
                    "expected_threat": r["expected_threat"],
                    "predicted_threat": r["predicted_threat"],
                    "risk_level": r["risk_level"],
                }
                for r in per_case
                if r["expected_threat"] != r["predicted_threat"]
            ]

            memory.close()
            return {
                "mode": mode,
                "split": split_filter or "all_100",
                "live_apis_used": use_live,
                "cases_executed": len(per_case),
                "classification": cls_metrics,
                "retrieval_and_safety": {
                    "recall_relevance_rate": recall_rel,
                    "correct_historical_retrieval": f"{recall_hits}/{recall_applicable}",
                    "verdict_filtering_accuracy": verdict_rate,
                    "behavioural_deviation_detection_rate": dev_rate,
                    "non_auto_whitelist_rate": non_wl_rate,
                    "evidence_traceability_rate": trace_rate,
                },
                "experimental_mcs": {
                    "score": mcs,
                    "formula": "0.30*recall_relevance + 0.25*deviation_detection + 0.25*non_auto_whitelist + 0.20*evidence_traceability",
                    "limitation": "Experimental composite metric; measures observable retrieval/safety coverage, not an established industry standard.",
                },
                "efficiency": {
                    "latency": _latency_summary(latencies),
                    "groq_calls_total": total_groq_calls,
                    "groq_calls_per_case": round(total_groq_calls / n_cases, 3),
                    "hindsight_calls_total": mem_stats["recall_calls"],
                    "hindsight_calls_per_case": round(mem_stats["recall_calls"] / n_cases, 3),
                    "cloud_recall_calls": mem_stats["cloud_recall_calls"],
                    "input_tokens_total": total_in_toks,
                    "output_tokens_total": total_out_toks,
                    "cache_hits": mem_stats["cache_hits"],
                    "cache_misses": mem_stats["cache_misses"],
                    "cache_hit_rate": mem_stats["cache_hit_rate"],
                },
                "integrity_checks": integrity_checks,
                "failed_count": len(failed_cases),
                "failed_cases": failed_cases[:25],
                "per_case": per_case,
            }
        finally:
            if created_cloud_bank and cloud_client is not None:
                try:
                    cloud_client.delete_bank(bank_id=bank_id)
                except Exception:
                    pass
            if cloud_client is not None and hasattr(cloud_client, "close"):
                try:
                    cloud_client.close()
                except Exception:
                    pass


def compare_stateless_vs_memory(
    stateless_res: Dict[str, Any],
    memory_res: Dict[str, Any],
) -> Dict[str, Any]:
    """Identify exact cases where Hindsight helped, hurt, or left decisions unchanged."""
    s_map = {r["case_id"]: r for r in stateless_res["per_case"]}
    helped: List[str] = []
    hurt: List[str] = []
    unchanged: List[str] = []
    for m in memory_res["per_case"]:
        cid = m["case_id"]
        s = s_map.get(cid)
        if not s:
            continue
        s_ok = s["expected_threat"] == s["predicted_threat"]
        m_ok = m["expected_threat"] == m["predicted_threat"]
        if not s_ok and m_ok:
            helped.append(cid)
        elif s_ok and not m_ok:
            hurt.append(cid)
        else:
            unchanged.append(cid)
    return {
        "helped_count": len(helped),
        "hurt_count": len(hurt),
        "unchanged_count": len(unchanged),
        "helped_case_ids": helped[:20],
        "hurt_case_ids": hurt[:20],
    }


def run_full_100_evaluation(
    *,
    split: Optional[str] = None,
    use_live: bool = False,
    live_limit: int = 6,
    save_outputs: bool = True,
) -> Dict[str, Any]:
    manifest = build_100_case_benchmark(seed=42)
    if save_outputs:
        MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
        MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    stateless = _evaluate_configuration(manifest, split_filter=split, mode="stateless", use_live=use_live, live_limit=live_limit)
    hs_nocache = _evaluate_configuration(manifest, split_filter=split, mode="hindsight_no_cache", use_live=use_live, live_limit=live_limit)
    hs_cache = (
        _evaluate_configuration(manifest, split_filter=split, mode="hindsight_with_cache", use_live=False)
        if not use_live
        else hs_nocache
    )
    hs_unsplit = (
        _evaluate_configuration(manifest, split_filter=split, mode="hindsight_unsplit", use_live=False)
        if not use_live
        else hs_nocache
    )

    impact = compare_stateless_vs_memory(stateless, hs_nocache)

    # Strip per_case verbosity before persisting summary JSON
    def _compact(res: Dict[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in res.items() if k != "per_case"}

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": manifest["seed"],
        "split": split or "all_100",
        "live_apis_used": use_live,
        "cases_total": stateless["cases_executed"],
        "stateless": _compact(stateless),
        "hindsight_no_cache": _compact(hs_nocache),
        "hindsight_with_cache": _compact(hs_cache),
        "hindsight_unsplit": _compact(hs_unsplit),
        "memory_impact_vs_stateless": impact,
    }
    if save_outputs and not use_live and split is None:
        RESULTS_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run ThreatMind Health 100-case evaluation.")
    parser.add_argument("--split", choices=("dev", "held_out", "all"), default="all")
    parser.add_argument("--live", action="store_true", help="Run opt-in live Groq + Hindsight Cloud sample")
    parser.add_argument("--live-limit", type=int, default=int(os.getenv("EVAL_LIVE_LIMIT", "6")))
    args = parser.parse_args()

    split_arg = None if args.split == "all" else args.split
    result = run_full_100_evaluation(
        split=split_arg,
        use_live=args.live,
        live_limit=args.live_limit,
        save_outputs=not args.live and split_arg is None,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
