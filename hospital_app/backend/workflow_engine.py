"""Deterministic role-aware workflow state engine, prerequisite validator, and provenance builder.

Architectural rationale (why workflow evaluation is strictly deterministic in backend code):
  1. Never let an LLM guess whether a surgical consent is signed, a lab specimen is verified,
     a prescription hold is cleared, or a staff account is approved. Prerequisite checks MUST
     inspect live authoritative SQLite records deterministically.
  2. Every recommended `next_action` MUST cite explicit, authorized evidence distinguishing:
       - `live_database`     : authoritative current state from SQLite
       - `approved_document` : versioned institutional manual/policy/guideline
       - `historical_memory` : recalled per-user workflow episode or SOC memory (advisory only)
  3. Memory freshness & conflict invariant: remembered episodes or document versions NEVER
     override live database state or grant access. Whenever a remembered document version was
     superseded or a recalled workflow state conflicts with live records, the conflict is
     surfaced explicitly in `workflow.stale_or_conflicting_memory` and `uncertainty`.
  4. Advisory safety boundary: clinical recommendations identify information/workflow steps
     and human escalation targets; they NEVER diagnose, prescribe, or execute clinical writes.
"""
from __future__ import annotations

from typing import Any


def _ev(
    source_type: str,
    resource: str,
    item_id: str,
    *,
    status: str = "verified",
    detail: str = "",
) -> dict[str, Any]:
    """Construct a FHIR-inspired provenance evidence reference."""
    out: dict[str, Any] = {
        "source_type": source_type,  # live_database | approved_document | historical_memory
        "resource": resource,
        "id": str(item_id),
        "status": status,
    }
    if detail:
        out["detail"] = detail[:140]
    return out


def _action(
    action: str,
    reason: str,
    *,
    requires_human_review: bool = True,
    escalation_target: str = "",
    evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Construct a verified, advisory next action grounded in authorized evidence."""
    item: dict[str, Any] = {
        "action": action,
        "reason": reason,
        "requires_human_review": bool(requires_human_review),
        "evidence": list(evidence or []),
    }
    if escalation_target:
        item["escalation_target"] = escalation_target
    return item


def _check_memory_conflicts(
    *,
    recalled_episodes: list[dict[str, Any]],
    stale_documents: list[dict[str, str]],
    record: dict[str, Any] | None = None,
    tasks: list[dict[str, Any]] | None = None,
) -> tuple[list[str], list[str]]:
    """Detect stale remembered document versions or recalled states contradicted by live DB rows."""
    conflicts: list[str] = []
    uncertainties: list[str] = []

    for sd in stale_documents or []:
        msg = (
            f"Remembered document {sd['doc_id']} ({sd['remembered_version']}) has been superseded "
            f"by live approved version {sd['current_version']}."
        )
        conflicts.append(msg)
        uncertainties.append(msg)

    # Check if an older episode mentions a 'held'/'pending' item that live DB now shows verified/completed.
    live_rx_all_verified = bool(
        record
        and record.get("prescriptions")
        and all("verified" in str(rx.get("review_status", "")).lower() for rx in record["prescriptions"])
    )
    live_tasks_all_done = bool(
        tasks and all(str(t.get("status", "")).upper() == "COMPLETED" for t in tasks)
    )
    for ep in recalled_episodes or []:
        summ_low = str(ep.get("summary") or "").lower()
        if live_rx_all_verified and any(w in summ_low for w in ("held", "hold", "pending review")):
            msg = (
                f"Historical memory ({ep.get('episode_key', 'episode')}) referenced a prescription hold, "
                "but live database records currently show all retrieved prescriptions as verified."
            )
            conflicts.append(msg)
            uncertainties.append(msg)
        if live_tasks_all_done and "pending" in summ_low and "task" in summ_low:
            msg = (
                f"Historical memory ({ep.get('episode_key', 'episode')}) referenced pending care tasks, "
                "but live database records now show those tasks completed."
            )
            conflicts.append(msg)
            uncertainties.append(msg)

    return conflicts, uncertainties


def evaluate_role_workflow(
    *,
    role: str,
    scope: str,
    intent: str,
    record: dict[str, Any] | None = None,
    surgery_schedule: dict[str, Any] | None = None,
    radiology_worklist: dict[str, Any] | None = None,
    reception_schedule: dict[str, Any] | None = None,
    pharmacy_data: dict[str, Any] | None = None,
    lab_data: dict[str, Any] | None = None,
    care_tasks: list[dict[str, Any]] | None = None,
    inventory_items: list[dict[str, Any]] | None = None,
    replenishment_requests: list[dict[str, Any]] | None = None,
    ops_summary: dict[str, Any] | None = None,
    soc_context: dict[str, Any] | None = None,
    cross_surface: dict[str, Any] | None = None,
    assigned_patients: list[dict[str, Any]] | None = None,
    docs: list[dict[str, Any]] | None = None,
    recalled_episodes: list[dict[str, Any]] | None = None,
    recalled_docs: list[dict[str, Any]] | None = None,
    stale_documents: list[dict[str, str]] | None = None,
    missing_information: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate verified workflow prerequisites and generate grounded next actions for any of the 11 roles.

    Never invents completed prerequisites, approvals, or clinical facts. Every check is
    backed strictly by live DB state, approved documents, or RBAC-verified memory references.
    """
    r = str(role or "").upper()
    completed: list[str] = []
    pending: list[str] = []
    next_actions: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    memory_sources: list[str] = []
    uncertainty: list[str] = list(missing_information or [])

    stale_conflicts, conflict_uncertainties = _check_memory_conflicts(
        recalled_episodes=recalled_episodes or [],
        stale_documents=stale_documents or [],
        record=record,
        tasks=care_tasks,
    )
    uncertainty.extend(u for u in conflict_uncertainties if u not in uncertainty)

    # Record provenance for recalled memory episodes & remembered documents
    for ep in (recalled_episodes or [])[:4]:
        ref = str(ep.get("episode_key") or ep.get("workflow_topic") or "episode")
        memory_sources.append(ref)
        evidence.append(
            _ev(
                "historical_memory",
                "AssistantEpisode",
                ref,
                status="corrected" if ep.get("corrected") else "advisory",
                detail=str(ep.get("summary", ""))[:100],
            )
        )
    for d in (docs or [])[:4]:
        evidence.append(
            _ev(
                "approved_document",
                "HospitalDocument",
                d["doc_id"],
                status=str(d.get("version", "approved")),
                detail=str(d.get("title", "")),
            )
        )
    for rd in (recalled_docs or [])[:3]:
        memory_sources.append(str(rd.get("doc_id", "")))

    workflow_type = f"{r.lower()}_workflow"
    status = "advisory"

    # 1. PATIENT workflow: follow-up instructions, appointment status, pending releases
    if r == "PATIENT":
        workflow_type = "patient_care_followup"
        if record:
            appts = record.get("appointments") or []
            consults = record.get("consultations") or []
            rxs = record.get("prescriptions") or []
            if appts:
                completed.append("upcoming_appointment_verified")
                evidence.append(_ev("live_database", "Appointment", appts[0].get("id", "APPT"), status=str(appts[0].get("status", "Scheduled"))))
            else:
                pending.append("appointment_confirmation")
            followups = [c for c in consults if c.get("followup_instructions")]
            if followups:
                completed.append("clinician_followup_recorded")
                ev_c = _ev("live_database", "Encounter", followups[0].get("id", "ENC"), status="released")
                evidence.append(ev_c)
                next_actions.append(
                    _action(
                        "Review your clinician's recorded follow-up instructions",
                        f"Documented after {followups[0].get('id', 'your last visit')}: {str(followups[0]['followup_instructions'])[:120]}",
                        requires_human_review=False,
                        escalation_target="Treating Clinician",
                        evidence=[ev_c],
                    )
                )
            if record.get("unreleased_records_notice"):
                pending.append("preliminary_records_clinician_release")
                uncertainty.append(record["unreleased_records_notice"])
                next_actions.append(
                    _action(
                        "Check back or contact your care team regarding pending preliminary results",
                        record["unreleased_records_notice"],
                        requires_human_review=True,
                        escalation_target="Treating Clinician",
                        evidence=[_ev("live_database", "PatientRecord", (record.get("profile") or {}).get("patient_id", "SELF"), status="pending_release")],
                    )
                )
            if rxs:
                completed.append("active_prescriptions_checked")
                evidence.append(_ev("live_database", "Prescription", rxs[0].get("id", "RX"), status=str(rxs[0].get("status", "Active"))))
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    # 2. SURGEON workflow: scheduled case, consent status, pre-op labs, surgical manual, equipment
    elif r == "SURGEON":
        workflow_type = "surgery_preparation"
        if surgery_schedule and surgery_schedule.get("cases"):
            case = surgery_schedule["cases"][0]
            cid = case["patient_id"]
            completed.append("case_assignment_verified")
            case_ev = _ev("live_database", "SurgicalCase", cid, status="assigned", detail=case.get("full_name", ""))
            evidence.append(case_ev)

            if case.get("consent_verified"):
                completed.append("consent_status_verified")
            else:
                pending.append("consent_status_review")
                next_actions.append(
                    _action(
                        "Review and verify recorded informed consent status",
                        "No verified signed consent record was found in current encounters or reports for this assigned case.",
                        requires_human_review=True,
                        escalation_target="Attending Surgeon / Surgical Coordinator",
                        evidence=[case_ev],
                    )
                )

            if case.get("pending_lab_ids"):
                pending.append("preoperative_lab_clearance")
                lab_evs = [_ev("live_database", "LabOrder", lid, status="pending") for lid in case["pending_lab_ids"][:3]]
                evidence.extend(lab_evs)
                next_actions.append(
                    _action(
                        "Verify pending preoperative laboratory clearance",
                        f"{len(case['pending_lab_ids'])} lab order(s) remain unverified ({', '.join(case['pending_lab_ids'][:3])}).",
                        requires_human_review=True,
                        escalation_target="Laboratory / Pre-op Nursing",
                        evidence=lab_evs,
                    )
                )
            else:
                completed.append("preoperative_labs_verified")

            low_eq = surgery_schedule.get("low_stock_equipment") or []
            if low_eq:
                pending.append("equipment_availability_review")
                eq_evs = [_ev("live_database", "InventoryItem", it["item_id"], status="below_reorder") for it in low_eq[:3]]
                evidence.extend(eq_evs)
                next_actions.append(
                    _action(
                        "Verify Surgery equipment availability and initiate replenishment if needed",
                        f"{len(low_eq)} Surgery item(s) are at or below reorder threshold ({', '.join(it['item_id'] for it in low_eq[:3])}).",
                        requires_human_review=True,
                        escalation_target="Materials Management / OR Supply Coordinator",
                        evidence=eq_evs,
                    )
                )
            else:
                completed.append("surgery_equipment_checked")

            manuals = surgery_schedule.get("approved_manuals") or []
            if manuals:
                completed.append("approved_procedure_manual_available")
                m_ev = _ev("approved_document", "HospitalDocument", manuals[0]["doc_id"], status=manuals[0]["version"])
                evidence.append(m_ev)
            else:
                pending.append("procedure_manual_lookup")
        elif record:
            completed.append("assigned_chart_verified")
            pid = (record.get("profile") or {}).get("patient_id", "PATIENT")
            evidence.append(_ev("live_database", "Patient", pid, status="assigned"))
            pending_labs = [l for l in (record.get("lab_orders") or []) if str(l.get("specimen_status", "")).upper() != "VERIFIED"]
            if pending_labs:
                pending.append("pending_diagnostic_review")
                next_actions.append(
                    _action(
                        "Follow up on pending lab orders before finalizing surgical plan",
                        f"Pending lab(s): {', '.join(l['id'] for l in pending_labs[:3])}.",
                        requires_human_review=True,
                        evidence=[_ev("live_database", "LabOrder", pending_labs[0]["id"], status="pending")],
                    )
                )
            if not any(
                "consent" in f"{c.get('chief_complaint', '')} {c.get('clinical_notes', '')}".lower()
                for c in (record.get("consultations") or [])
            ):
                pending.append("consent_status_review")
                next_actions.append(
                    _action(
                        "Confirm documented informed consent in the surgical chart",
                        "No explicit surgical consent verification appears in retrieved encounters.",
                        requires_human_review=True,
                        escalation_target="Surgical Team",
                        evidence=[_ev("live_database", "Patient", pid, status="missing_consent_record")],
                    )
                )
        elif assigned_patients:
            completed.append("assigned_roster_verified")
            evidence.append(_ev("live_database", "AssignedRoster", f"{len(assigned_patients)}_patients", status="verified"))
            next_actions.append(
                _action(
                    "Select an assigned surgical case to run full preoperative checklist verification",
                    f"{len(assigned_patients)} assigned patient(s) available in your surgical roster.",
                    requires_human_review=False,
                    evidence=[_ev("live_database", "Patient", assigned_patients[0]["patient_id"], status="assigned")],
                )
            )
        status = "blocked" if "consent_status_review" in pending else ("incomplete" if pending else ("ready" if completed else "advisory"))

    # 3. DOCTOR workflow: assigned chart review, pending labs/notes, clinical guidelines
    elif r == "DOCTOR":
        workflow_type = "clinical_case_review"
        if record:
            pid = (record.get("profile") or {}).get("patient_id", "PATIENT")
            completed.append("patient_assignment_verified")
            evidence.append(_ev("live_database", "Patient", pid, status="assigned"))
            pending_labs = [l for l in (record.get("lab_orders") or []) if str(l.get("specimen_status", "")).upper() != "VERIFIED"]
            unreleased = [c for c in (record.get("consultations") or []) if not int(c.get("released", 1))]
            if pending_labs:
                pending.append("pending_lab_review")
                l_ev = _ev("live_database", "LabOrder", pending_labs[0]["id"], status="pending")
                evidence.append(l_ev)
                next_actions.append(
                    _action(
                        "Review pending laboratory results once verified",
                        f"Lab {pending_labs[0]['id']} ({pending_labs[0].get('test_name', '')}) is still {pending_labs[0].get('specimen_status', 'IN_ANALYSIS')}.",
                        requires_human_review=True,
                        escalation_target="Laboratory",
                        evidence=[l_ev],
                    )
                )
            else:
                completed.append("lab_results_verified")
            if unreleased:
                pending.append("draft_note_signoff")
                c_ev = _ev("live_database", "Encounter", unreleased[0]["id"], status="unreleased_draft")
                evidence.append(c_ev)
                next_actions.append(
                    _action(
                        "Review and sign off unreleased consultation draft",
                        f"Encounter {unreleased[0]['id']} is currently marked unreleased.",
                        requires_human_review=True,
                        escalation_target="Attending Physician",
                        evidence=[c_ev],
                    )
                )
        elif assigned_patients:
            completed.append("assigned_roster_verified")
            next_actions.append(
                _action(
                    "Open an assigned patient chart to review longitudinal history and pending results",
                    f"You have {len(assigned_patients)} assigned patient(s) in your active panel.",
                    requires_human_review=False,
                    evidence=[_ev("live_database", "Patient", assigned_patients[0]["patient_id"], status="assigned")],
                )
            )
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    # 4. NURSE / STAFF workflow: shift handover, assigned care tasks, pending docs
    elif r in {"NURSE", "STAFF"}:
        workflow_type = "shift_handover_and_tasks"
        open_tasks = [t for t in (care_tasks or []) if str(t.get("status", "")).upper() != "COMPLETED"]
        if assigned_patients or record:
            completed.append("patient_assignment_verified")
        if open_tasks:
            pending.append("open_shift_care_tasks")
            t_evs = [_ev("live_database", "CareTask", t["id"], status=str(t.get("status", "PENDING"))) for t in open_tasks[:3]]
            evidence.extend(t_evs)
            next_actions.append(
                _action(
                    "Complete pending shift handover care tasks",
                    f"{len(open_tasks)} task(s) remain open; top item {open_tasks[0]['id']}: {open_tasks[0].get('description', '')[:100]}",
                    requires_human_review=True,
                    escalation_target="Charge Nurse / Treating Clinician",
                    evidence=t_evs,
                )
            )
        elif care_tasks is not None:
            completed.append("shift_care_tasks_complete")
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    # 5. PHARMACIST workflow: prescription holds, reconciliation, formulary, pharmacy stock
    elif r == "PHARMACIST":
        workflow_type = "medication_reconciliation"
        rxs = (pharmacy_data or {}).get("prescriptions") or []
        stock = (pharmacy_data or {}).get("pharmacy_stock") or inventory_items or []
        if rxs:
            completed.append("authorized_prescriptions_loaded")
            held = [rx for rx in rxs if "pending" in str(rx.get("review_status", "")).lower() or "hold" in str(rx.get("status", "")).lower()]
            if held:
                pending.append("prescription_hold_reconciliation")
                rx_ev = _ev("live_database", "Prescription", held[0]["id"], status=str(held[0].get("review_status", "Pending Review")))
                evidence.append(rx_ev)
                next_actions.append(
                    _action(
                        "Complete pharmacist medication reconciliation for pending/held prescription",
                        f"{held[0]['id']} ({held[0].get('medication', '')}) currently has status '{held[0].get('review_status', 'Pending Review')}'.",
                        requires_human_review=True,
                        escalation_target="Prescribing Clinician / Lead Pharmacist",
                        evidence=[rx_ev],
                    )
                )
            else:
                completed.append("prescriptions_reconciled")
        low_stock = [it for it in stock if it.get("below_threshold")]
        if low_stock:
            pending.append("pharmacy_stock_replenishment")
            s_ev = _ev("live_database", "InventoryItem", low_stock[0]["item_id"], status="below_reorder")
            evidence.append(s_ev)
            next_actions.append(
                _action(
                    "Submit replenishment request for low-stock pharmacy item",
                    f"{low_stock[0]['item_id']} ({low_stock[0]['item_name']}) qty={low_stock[0]['quantity_available']} <= reorder threshold {low_stock[0]['reorder_threshold']}.",
                    requires_human_review=True,
                    escalation_target="Inventory Manager",
                    evidence=[s_ev],
                )
            )
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    # 6. LAB_STAFF workflow: specimen processing status, pending orders, lab protocol
    elif r == "LAB_STAFF":
        workflow_type = "specimen_processing"
        labs = (lab_data or {}).get("lab_orders") or []
        if labs:
            completed.append("authorized_lab_orders_loaded")
            pending_labs = [l for l in labs if str(l.get("specimen_status", "")).upper() != "VERIFIED"]
            if pending_labs:
                pending.append("specimen_verification_pending")
                l_evs = [_ev("live_database", "LabOrder", l["id"], status=str(l.get("specimen_status", "IN_ANALYSIS"))) for l in pending_labs[:3]]
                evidence.extend(l_evs)
                next_actions.append(
                    _action(
                        "Complete specimen verification and quality control check",
                        f"{len(pending_labs)} assigned lab order(s) await verification ({', '.join(l['id'] for l in pending_labs[:3])}).",
                        requires_human_review=True,
                        escalation_target="Laboratory Supervisor",
                        evidence=l_evs,
                    )
                )
            else:
                completed.append("all_retrieved_specimens_verified")
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    # 7. RADIOLOGIST workflow: assigned imaging studies, prior comparisons, imaging protocols
    elif r == "RADIOLOGIST":
        workflow_type = "imaging_interpretation"
        studies = (radiology_worklist or {}).get("imaging_studies") or []
        priors = (radiology_worklist or {}).get("prior_imaging_reports") or []
        if studies:
            completed.append("assigned_imaging_studies_loaded")
            st_ev = _ev("live_database", "ImagingReport", studies[0]["id"], status="pacs_available", detail=studies[0].get("pacs_ref", ""))
            evidence.append(st_ev)
            if priors:
                completed.append("prior_imaging_reports_available")
                evidence.append(_ev("live_database", "Report", priors[0]["id"], status=str(priors[0].get("status", "Final"))))
            else:
                pending.append("prior_imaging_comparison_unavailable")
                uncertainty.append("No prior finalized imaging reports were found for longitudinal comparison.")
            next_actions.append(
                _action(
                    "Review PACS study and correlate with prior imaging and department protocol",
                    f"Assigned study {studies[0]['id']} ({studies[0].get('modality', '')}) is available at {studies[0].get('pacs_ref', 'internal PACS')}.",
                    requires_human_review=True,
                    escalation_target="Attending Radiologist",
                    evidence=[st_ev],
                )
            )
        else:
            pending.append("no_assigned_imaging_studies")
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    # 8. RECEPTIONIST workflow: scheduling conflicts, unassigned slots, administrative check-in ONLY
    elif r == "RECEPTIONIST":
        workflow_type = "appointment_scheduling"
        appts = (reception_schedule or {}).get("appointments") or []
        conflicts = (reception_schedule or {}).get("scheduling_conflicts") or []
        missing_admin = (reception_schedule or {}).get("missing_admin_info") or []
        if appts:
            completed.append("administrative_schedule_loaded")
            evidence.append(_ev("live_database", "Appointment", appts[0]["appointment_id"], status=str(appts[0].get("status", "Scheduled"))))
        if conflicts:
            pending.append("resolve_scheduling_conflicts")
            c_ev = _ev("live_database", "AppointmentConflict", f"{conflicts[0]['appointment_a']}/{conflicts[0]['appointment_b']}", status="conflict")
            evidence.append(c_ev)
            next_actions.append(
                _action(
                    "Resolve overlapping clinician appointment slot",
                    f"Appointments {conflicts[0]['appointment_a']} and {conflicts[0]['appointment_b']} overlap at {conflicts[0]['scheduled_at']}.",
                    requires_human_review=True,
                    escalation_target="Scheduling Coordinator",
                    evidence=[c_ev],
                )
            )
        if missing_admin:
            pending.append("complete_missing_scheduling_metadata")
            next_actions.append(
                _action(
                    "Assign clinician or confirm registration details for incomplete booking",
                    missing_admin[0],
                    requires_human_review=True,
                    escalation_target="Department Front Desk Lead",
                    evidence=[_ev("live_database", "ScheduleCheck", "MISSING_CLINICIAN", status="incomplete")],
                )
            )
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    # 9. INVENTORY_MANAGER workflow: low-stock shortages, replenishment approvals, maintenance
    elif r == "INVENTORY_MANAGER":
        workflow_type = "stock_replenishment"
        items = inventory_items or []
        reqs = replenishment_requests or []
        if items:
            completed.append("authoritative_inventory_queried")
        low = [it for it in items if it.get("below_threshold")]
        pending_reqs = [rq for rq in reqs if str(rq.get("status", "")).upper() == "PENDING"]
        if low:
            pending.append("reorder_threshold_shortages")
            ev_i = _ev("live_database", "InventoryItem", low[0]["item_id"], status="below_reorder")
            evidence.append(ev_i)
            next_actions.append(
                _action(
                    "Review low-stock items and coordinate supplier replenishment",
                    f"{len(low)} item(s) at or below reorder threshold (e.g. {low[0]['item_id']} qty={low[0]['quantity_available']}).",
                    requires_human_review=True,
                    escalation_target="Supply Chain / Procurement",
                    evidence=[ev_i],
                )
            )
        if pending_reqs:
            pending.append("pending_replenishment_approvals")
            ev_r = _ev("live_database", "ReplenishmentRequest", pending_reqs[0]["id"], status="PENDING")
            evidence.append(ev_r)
            next_actions.append(
                _action(
                    "Review and explicitly approve or reject pending replenishment requests",
                    f"{len(pending_reqs)} pending replenishment request(s) require authorized confirmation.",
                    requires_human_review=True,
                    escalation_target="Inventory Manager",
                    evidence=[ev_r],
                )
            )
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    # 10. HOSPITAL_ADMIN workflow: pending staff approvals, shortages, access denials
    elif r == "HOSPITAL_ADMIN":
        workflow_type = "hospital_operations_oversight"
        if ops_summary:
            completed.append("operational_metrics_loaded")
            evidence.append(_ev("live_database", "OperationsSummary", "OPS-LIVE", status="live"))
            pend_staff = ops_summary.get("pending_staff_approvals") or []
            shortages = ops_summary.get("inventory_shortages") or []
            if pend_staff:
                pending.append("staff_account_approvals")
                next_actions.append(
                    _action(
                        "Review pending institutional staff account approvals",
                        f"{len(pend_staff)} staff account(s) await approval ({', '.join(s['username'] for s in pend_staff[:3])}).",
                        requires_human_review=True,
                        escalation_target="Hospital Administrator / Department Chair",
                        evidence=[_ev("live_database", "StaffAccount", pend_staff[0].get("id") or pend_staff[0].get("account_id") or pend_staff[0].get("username", "STAFF"), status="pending_approval")],
                    )
                )
            if shortages:
                pending.append("department_inventory_shortages")
                next_actions.append(
                    _action(
                        "Escalate critical inventory shortages to Materials Management",
                        f"{len(shortages)} hospital inventory item(s) are below reorder threshold.",
                        requires_human_review=True,
                        escalation_target="Materials Management",
                        evidence=[_ev("live_database", "InventorySummary", f"{len(shortages)}_shortages", status="below_reorder")],
                    )
                )
            if int(ops_summary.get("recent_access_denials", 0)) > 0:
                pending.append("security_access_denial_review")
                next_actions.append(
                    _action(
                        "Coordinate with Security Operations regarding recent access denials",
                        f"{ops_summary['recent_access_denials']} recent access-control denial(s) recorded.",
                        requires_human_review=True,
                        escalation_target="Security Operations Center (SOC)",
                        evidence=[_ev("live_database", "AccessDenialCount", str(ops_summary["recent_access_denials"]), status="observed")],
                    )
                )
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    # 11. ADMIN (Security Analyst) workflow: evidence, Hindsight threats/FPs, deviations, 4-surface correlation
    elif r == "ADMIN":
        workflow_type = "soc_incident_triage"
        if soc_context:
            aid = soc_context.get("alert_id", "ALERT")
            completed.append("deterministic_rules_evaluated")
            completed.append("hindsight_memory_recalled")
            a_ev = _ev("live_database", "SecurityAlert", aid, status="active")
            evidence.append(a_ev)
            comps = soc_context.get("workflow_comparisons") or []
            has_dev = any(c.get("deviations") for c in comps)
            if has_dev:
                pending.append("behavioural_deviation_human_verification")
                next_actions.append(
                    _action(
                        "Verify behavioural deviation against prior approved workflow before whitelisting",
                        "Current event deviates from recalled historical routine workflow; prior false-positive verdict cannot auto-approve.",
                        requires_human_review=True,
                        escalation_target="SOC Lead / Department Owner",
                        evidence=[a_ev],
                    )
                )
            if cross_surface and cross_surface.get("cross_surface_detected"):
                pending.append("cross_surface_timeline_review")
                next_actions.append(
                    _action(
                        "Inspect 4-surface correlated activity timeline",
                        f"Linked events span {', '.join(cross_surface['surfaces_involved'])} within {cross_surface['window_hours']}h.",
                        requires_human_review=True,
                        escalation_target="Security Analyst",
                        evidence=[
                            _ev("live_database", "CrossSurfaceTimeline", aid, status=f"{cross_surface['related_count']}_linked")
                        ],
                    )
                )
            pending.append("analyst_verdict_and_response_approval")
            next_actions.append(
                _action(
                    "Record explicit analyst verdict and (if confirmed) submit human-approved response request",
                    "High-impact actions such as session revocation require explicit administrator approval.",
                    requires_human_review=True,
                    escalation_target="Security Administrator",
                    evidence=[a_ev],
                )
            )
        status = "incomplete" if pending else ("ready" if completed else "advisory")

    return {
        "workflow": {
            "type": workflow_type,
            "status": status,
            "completed_checks": completed,
            "pending_checks": pending,
            "stale_or_conflicting_memory": stale_conflicts,
        },
        "next_actions": next_actions,
        "evidence": evidence,
        "memory_sources": list(dict.fromkeys(ms for ms in memory_sources if ms)),
        "uncertainty": list(dict.fromkeys(u for u in uncertainty if u)),
    }
