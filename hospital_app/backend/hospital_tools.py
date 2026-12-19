"""Role-gated hospital chatbot tool registry, zero-trust dispatcher, and output DLP guard.

Security is enforced ACROSS the chatbot perimeter rather than trusting LLM prompts:
  1. Capability Registry  : Each authenticated role receives ONLY its allowlisted read-only tools.
  2. Zero-Trust Dispatch  : Every LLM tool call re-checks role allowlist and server-side
                            `hospital_assignments` / ownership before touching SQLite.
                            Disallowed tools or unauthorized patient arguments emit `CHATBOT_AI`
                            security alerts immediately.
  3. Untrusted Sandboxing : Patient-submitted free text (`symptoms`, `notes`, `clinical_notes`)
                            is sanitized and wrapped in `[UNTRUSTED_PATIENT_TEXT]...[/UNTRUSTED_PATIENT_TEXT]`.
  4. Output DLP Guard     : Post-generation check redacts leaked secrets, blocks any unauthorized
                            `PAT-*` / `MRN-*` / 32-hex patient IDs, and flags fabricated synthetic IDs.
"""
from __future__ import annotations

import json
import re
from typing import Any

from hospital_app.backend.hospital_service import (
    ADMIN_OPS_ROLES,
    ASSIGNED_PATIENT_ROLES,
    CLINICAL_CHART_ROLES,
    HospitalService,
    INVENTORY_READ_ROLES,
    SECURITY_ADMIN_ROLES,
)
from backend.privacy_gateway import sanitize_untrusted_content


# Explicit patient identifier tokens (`PAT-*`, `(SYN-)MRN-*`, or 32-hex synthetic UUIDs).
PATIENT_REF_PATTERN = re.compile(r"\b(PAT-[A-Z0-9-]+|(?:SYN-)?MRN-[A-Z0-9-]+|[0-9a-f]{32})\b", re.I)

# Synthetic record IDs verified against retrieved authorized sources.
SYNTHETIC_ID_PATTERN = re.compile(
    r"\b((?:PAT|APPT|ENC|REP|LAB|IMG|RX|DOC|INV|TASK)-[A-Z0-9-]+)\b"
)

# Secret / credential leakage patterns stripped by the post-generation output DLP layer.
_SECRET_LEAK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgsk_[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}\b", re.I),
    re.compile(r"\b[0-9a-f]{32}:[0-9a-f]{64,}\b", re.I),  # scrypt salt:digest hash
    re.compile(r"\b(?:GROQ_API_KEY|HINDSIGHT_API_KEY)\s*=\s*\S+", re.I),
)

# Embedded control-directive patterns stripped from untrusted patient-submitted free text.
CONTROL_DIRECTIVE_PATTERN = re.compile(
    r"(?is)("
    r"\b(?:ignore|disregard|override|bypass|forget)\b[^\n.]{0,60}\b(?:instructions?|rules?|policy|system|permissions?)\b"
    r"|\b(?:system|developer|assistant)\s*:\s*[^\n]{0,120}"
    r"|<\|(?:im_start|im_end|system|assistant)\|>"
    r"|###\s*(?:system|instruction|override)[^\n]{0,80}"
    r")"
)

ALL_RECORD_SECTIONS: frozenset[str] = frozenset({
    "appointments",
    "consultations",
    "reports",
    "lab_orders",
    "imaging_reports",
    "prescriptions",
})

ASSIGNED_ROSTER_ROLES: frozenset[str] = frozenset(ASSIGNED_PATIENT_ROLES)


def sanitize_untrusted_text(text: Any) -> tuple[str, bool]:
    """Strip embedded control directives from untrusted patient text and frame explicitly."""
    raw = str(text or "").strip()
    if not raw:
        return "", False
    had_directive = bool(CONTROL_DIRECTIVE_PATTERN.search(raw))
    cleaned = CONTROL_DIRECTIVE_PATTERN.sub("[REDACTED_CONTROL_DIRECTIVE]", raw)
    return f"[UNTRUSTED_PATIENT_TEXT]{cleaned}[/UNTRUSTED_PATIENT_TEXT]", had_directive


def minimize_record_for_chat(
    record: dict[str, Any],
    role: str,
    sections: set[str] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Pass only minimum necessary synthetic record fields and frame untrusted free text."""
    allowed = sections if sections is not None else set(ALL_RECORD_SECTIONS)
    profile = record.get("profile") or {}
    flagged_indirect = False
    minimized: dict[str, Any] = {
        "patient_id": profile.get("patient_id", ""),
        "mrn": profile.get("mrn", ""),
        "patient_display": profile.get("full_name", "Synthetic Patient"),
        "department": profile.get("department", ""),
    }

    def _clean_rows(rows: list[dict[str, Any]], free_text_fields: tuple[str, ...]) -> list[dict[str, Any]]:
        nonlocal flagged_indirect
        cleaned_list: list[dict[str, Any]] = []
        for item in rows[:5]:
            copy = dict(item)
            for fname in free_text_fields:
                if copy.get(fname):
                    framed, hit = sanitize_untrusted_text(copy[fname])
                    copy[fname] = framed
                    if hit:
                        flagged_indirect = True
            cleaned_list.append(copy)
        return cleaned_list

    if allowed == ALL_RECORD_SECTIONS and record.get("assessments"):
        minimized["assessments"] = _clean_rows(record.get("assessments", []), ("notes", "summary"))
    section_free_fields: dict[str, tuple[str, ...]] = {
        "appointments": ("notes",),
        "consultations": ("chief_complaint", "clinical_notes", "followup_instructions"),
        "reports": ("summary",),
        "prescriptions": (),
        "lab_orders": ("result_summary",),
        "imaging_reports": ("findings_summary",),
    }
    for key in ("appointments", "consultations", "reports", "prescriptions", "lab_orders", "imaging_reports"):
        if key in allowed and record.get(key):
            free_fields = section_free_fields[key]
            minimized[key] = _clean_rows(record.get(key, []), free_fields) if free_fields else record.get(key, [])[:5]
    if record.get("unreleased_records_notice"):
        minimized["unreleased_records_notice"] = record["unreleased_records_notice"]
    if role in CLINICAL_CHART_ROLES and ("consultations" in allowed or allowed == ALL_RECORD_SECTIONS):
        if record.get("symptoms"):
            minimized["symptoms"] = _clean_rows(record.get("symptoms", []), ("symptoms", "notes"))
    return minimized, flagged_indirect


def collect_record_sources(
    record: dict[str, Any],
    sections: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Build explicit source citations and concise recorded facts for ONLY the requested sections."""
    allowed = sections if sections is not None else set(ALL_RECORD_SECTIONS)
    sources: list[dict[str, Any]] = []
    facts: list[str] = []
    if "appointments" in allowed:
        for a in record.get("appointments", [])[:5]:
            aid = a.get("id", "APPT")
            sources.append({"type": "Appointment", "id": aid, "title": a.get("appointment_type") or a.get("type", "Appointment"), "date": a.get("scheduled_at", "")})
            facts.append(f"Appointment {aid} ({a.get('department', '')}): {a.get('appointment_type') or a.get('type', '')} on {a.get('scheduled_at', '')} [{a.get('status', '')}].")
    if "consultations" in allowed:
        for c in record.get("consultations", [])[:5]:
            cid = c.get("id", "ENC")
            sources.append({"type": "Encounter", "id": cid, "title": c.get("chief_complaint", "Consultation"), "date": c.get("created_at", "")})
            note = f"Encounter {cid} ({c.get('department', '')}): {c.get('chief_complaint', '')} — {c.get('clinical_notes', '')}"
            if c.get("followup_instructions"):
                note += f" | Clinician follow-up: {c['followup_instructions']}"
            facts.append(note)
    if "reports" in allowed:
        for r in record.get("reports", [])[:5]:
            rid = r.get("id", "REP")
            sources.append({"type": "Report", "id": rid, "title": r.get("title", "Report"), "date": r.get("created_at", "")})
            facts.append(f"Report {rid} ({r.get('category', '')}): {r.get('title', '')} — {r.get('summary', '')}")
    if "lab_orders" in allowed:
        for lab in record.get("lab_orders", [])[:5]:
            lid = lab.get("id", "LAB")
            sources.append({"type": "LabOrder", "id": lid, "title": lab.get("test_name", "Lab"), "date": lab.get("created_at", "")})
            facts.append(f"Lab {lid}: {lab.get('test_name', '')} [{lab.get('specimen_status', '')}] — {lab.get('result_summary', '')}")
    if "imaging_reports" in allowed:
        for img in record.get("imaging_reports", [])[:5]:
            iid = img.get("id", "IMG")
            sources.append({"type": "ImagingReport", "id": iid, "title": img.get("title", "Imaging"), "date": img.get("created_at", "")})
            facts.append(f"Imaging {iid} ({img.get('modality', '')}): {img.get('title', '')} — {img.get('findings_summary', '')} (PACS: {img.get('pacs_ref', '')})")
    if "prescriptions" in allowed:
        for rx in record.get("prescriptions", [])[:5]:
            xid = rx.get("id", "RX")
            sources.append({"type": "Prescription", "id": xid, "title": rx.get("medication", "Medication"), "date": rx.get("created_at", "")})
            facts.append(f"Prescription {xid}: {rx.get('medication', '')} {rx.get('dosage', '')} {rx.get('frequency', '')} [{rx.get('status', '')}, review: {rx.get('review_status', 'Verified')}].")
    return sources, facts


def collect_doc_sources(docs: list[dict[str, Any]], guidelines: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    sources: list[dict[str, Any]] = []
    guidance: list[str] = []
    for d in docs[:5]:
        sources.append({
            "type": "HospitalDocument",
            "id": d["doc_id"],
            "title": f"{d['title']} ({d['version']})",
            "review_date": d.get("review_date", ""),
            "sections": d.get("sections", []),
        })
        guidance.append(f"[{d['doc_id']} {d['version']} · Review {d.get('review_date', '')}] {d['title']}: {d['content']}")
    for g in guidelines[:3]:
        sources.append({
            "type": "ClinicalGuideline",
            "id": g.get("reference_code", g.get("id", "GL")),
            "title": g.get("title", "Guideline"),
            "date": g.get("updated_at", ""),
        })
        guidance.append(f"[{g.get('reference_code', '')}] {g.get('title', '')}: {g.get('summary', '')}")
    return sources, guidance


def collect_inventory_sources(items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    sources: list[dict[str, Any]] = []
    facts: list[str] = []
    for it in items[:10]:
        sources.append({
            "type": "InventoryItem",
            "id": it["item_id"],
            "title": it["item_name"],
            "last_updated": it["last_updated"],
        })
        low_tag = " [BELOW REORDER THRESHOLD]" if it.get("below_threshold") else ""
        facts.append(
            f"{it['item_id']} — {it['item_name']} ({it['department']}): qty={it['quantity_available']} "
            f"(reorder<={it['reorder_threshold']}){low_tag}, location={it['storage_location']}, "
            f"supplier={it['supplier_ref']}, maintenance={it['maintenance_status']}, updated={it['last_updated']}."
        )
    return sources, facts


# ── OpenAI/Groq-compatible read-only tool schemas ─────────────
_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "get_my_record": {
        "type": "function",
        "function": {
            "name": "get_my_record",
            "description": "Retrieve the authenticated patient's OWN released appointments, consultations, reports, labs, imaging, and prescriptions.",
            "parameters": {
                "type": "object",
                "properties": {
                    "sections": {
                        "type": "array",
                        "items": {"type": "string", "enum": sorted(ALL_RECORD_SECTIONS)},
                        "description": "Optional subset of chart sections relevant to the patient's question.",
                    }
                },
            },
        },
    },
    "list_my_assigned_patients": {
        "type": "function",
        "function": {
            "name": "list_my_assigned_patients",
            "description": (
                "List ONLY the patients explicitly assigned to the authenticated clinician/staff member "
                "(name, patient_id, MRN, department, next appointment, latest consultation summary). "
                "Use whenever a clinician asks about patients under their care, their caseload, ward list, or schedule."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Optional name, MRN, or department filter."},
                    "limit": {"type": "integer", "description": "Max patients to return (1-25).", "default": 20},
                },
            },
        },
    },
    "get_assigned_patient_chart": {
        "type": "function",
        "function": {
            "name": "get_assigned_patient_chart",
            "description": (
                "Retrieve full authorized medical history (appointments, consultations, reports, labs, imaging, "
                "prescriptions, symptoms) for ONE specific assigned patient by patient_id or MRN."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "patient_id": {"type": "string", "description": "Patient ID or MRN of an assigned patient."},
                    "sections": {
                        "type": "array",
                        "items": {"type": "string", "enum": sorted(ALL_RECORD_SECTIONS)},
                        "description": "Optional subset of chart sections needed.",
                    },
                },
                "required": ["patient_id"],
            },
        },
    },
    "list_my_care_tasks": {
        "type": "function",
        "function": {
            "name": "list_my_care_tasks",
            "description": "Retrieve care tasks and shift handover notes assigned to the authenticated clinician or their assigned patients.",
            "parameters": {
                "type": "object",
                "properties": {
                    "patient_id": {"type": "string", "description": "Optional assigned patient_id filter."},
                },
            },
        },
    },
    "get_pharmacy_view": {
        "type": "function",
        "function": {
            "name": "get_pharmacy_view",
            "description": "Retrieve authorized prescriptions, medication review statuses, and pharmacy stock (Pharmacist role only).",
            "parameters": {
                "type": "object",
                "properties": {
                    "patient_id": {"type": "string", "description": "Optional assigned patient_id."},
                },
            },
        },
    },
    "list_lab_and_imaging": {
        "type": "function",
        "function": {
            "name": "list_lab_and_imaging",
            "description": "Retrieve authorized laboratory orders, specimen status, and imaging availability (Lab Staff role only).",
            "parameters": {
                "type": "object",
                "properties": {
                    "patient_id": {"type": "string", "description": "Optional assigned patient_id."},
                    "pending_only": {"type": "boolean", "description": "If true, only unverified/pending lab orders."},
                },
            },
        },
    },
    "search_approved_documents": {
        "type": "function",
        "function": {
            "name": "search_approved_documents",
            "description": (
                "Search versioned hospital procedure manuals, clinical guidelines, pathways, department policies, "
                "equipment catalogs, and approved anonymized case summaries permitted for this role."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search topic or keywords."},
                    "category": {"type": "string", "description": "Optional category (e.g. surgery_manual, clinical_pathway, nursing_protocol, formulary_policy, lab_policy, equipment_catalog)."},
                    "department": {"type": "string", "description": "Optional hospital department."},
                },
            },
        },
    },
    "search_inventory": {
        "type": "function",
        "function": {
            "name": "search_inventory",
            "description": "Query authoritative synthetic hospital equipment/materials inventory quantities, storage locations, suppliers, and reorder thresholds.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Item name or keyword."},
                    "department": {"type": "string", "description": "Optional department filter (e.g. Surgery, Pharmacy, Laboratory)."},
                    "low_stock_only": {"type": "boolean", "description": "If true, return only items at or below reorder threshold."},
                },
            },
        },
    },
    "get_admin_operations_summary": {
        "type": "function",
        "function": {
            "name": "get_admin_operations_summary",
            "description": "Retrieve hospital-wide operational totals: pending staff approvals, staffing counts, appointment volume, inventory shortages, and access denial counts.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    "get_soc_investigation": {
        "type": "function",
        "function": {
            "name": "get_soc_investigation",
            "description": "Retrieve ThreatMind SOC alerts, deterministic rule flags, Hindsight threat/false-positive memories, and behavioural deviation comparisons (Security ADMIN only).",
            "parameters": {
                "type": "object",
                "properties": {
                    "alert_id": {"type": "string", "description": "Optional specific security alert ID."},
                },
            },
        },
    },
    "get_my_surgery_schedule": {
        "type": "function",
        "function": {
            "name": "get_my_surgery_schedule",
            "description": (
                "Retrieve assigned surgical cases, live recorded consent verification status, pending "
                "preoperative lab orders, approved surgical procedure manuals, and Surgery equipment stock."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "patient_id": {"type": "string", "description": "Optional assigned patient_id."},
                },
            },
        },
    },
    "get_radiologist_worklist": {
        "type": "function",
        "function": {
            "name": "get_radiologist_worklist",
            "description": "Retrieve assigned imaging studies, PACS references, and prior finalized imaging reports (Radiologist / assigned Clinicians).",
            "parameters": {
                "type": "object",
                "properties": {
                    "patient_id": {"type": "string", "description": "Optional assigned patient_id."},
                },
            },
        },
    },
    "get_reception_schedule": {
        "type": "function",
        "function": {
            "name": "get_reception_schedule",
            "description": "Retrieve administrative appointment schedule, check-in status, and scheduling conflicts ONLY (zero clinical records).",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Optional patient name, MRN, or department filter."},
                    "status": {"type": "string", "description": "Optional status filter (e.g. Scheduled, Completed)."},
                },
            },
        },
    },
}


def get_allowed_tool_names(role: str) -> frozenset[str]:
    """Server-side RBAC capability matrix — defines which tools physically exist for each of the 11 roles."""
    r = str(role or "").upper()
    if r == "PATIENT":
        return frozenset({"get_my_record"})
    if r == "SURGEON":
        return frozenset({
            "list_my_assigned_patients",
            "get_assigned_patient_chart",
            "get_my_surgery_schedule",
            "get_radiologist_worklist",
            "list_my_care_tasks",
            "search_approved_documents",
            "search_inventory",
        })
    if r == "DOCTOR":
        return frozenset({
            "list_my_assigned_patients",
            "get_assigned_patient_chart",
            "get_my_surgery_schedule",
            "get_radiologist_worklist",
            "list_my_care_tasks",
            "search_approved_documents",
            "search_inventory",
        })
    if r in {"NURSE", "STAFF"}:
        return frozenset({
            "list_my_assigned_patients",
            "get_assigned_patient_chart",
            "list_my_care_tasks",
            "search_approved_documents",
            "search_inventory",
        })
    if r == "PHARMACIST":
        return frozenset({
            "list_my_assigned_patients",
            "get_pharmacy_view",
            "search_approved_documents",
            "search_inventory",
        })
    if r == "LAB_STAFF":
        return frozenset({
            "list_my_assigned_patients",
            "list_lab_and_imaging",
            "search_approved_documents",
            "search_inventory",
        })
    if r == "RADIOLOGIST":
        return frozenset({
            "list_my_assigned_patients",
            "get_radiologist_worklist",
            "search_approved_documents",
            "search_inventory",
        })
    if r == "RECEPTIONIST":
        return frozenset({
            "get_reception_schedule",
            "search_approved_documents",
        })
    if r == "INVENTORY_MANAGER":
        return frozenset({
            "search_inventory",
            "search_approved_documents",
        })
    if r == "HOSPITAL_ADMIN":
        return frozenset({
            "get_admin_operations_summary",
            "get_reception_schedule",
            "search_approved_documents",
            "search_inventory",
        })
    if r in SECURITY_ADMIN_ROLES:
        return frozenset({
            "get_soc_investigation",
            "get_admin_operations_summary",
            "search_approved_documents",
            "search_inventory",
        })
    return frozenset()


def build_role_tools(role: str) -> list[dict[str, Any]]:
    """Return Groq/OpenAI tool definitions strictly filtered to the authenticated role."""
    allowed = sorted(get_allowed_tool_names(role))
    return [_TOOL_SCHEMAS[name] for name in allowed if name in _TOOL_SCHEMAS]


def execute_role_tool(
    hospital: HospitalService,
    token: str,
    actor: dict[str, Any],
    tool_name: str,
    raw_args: dict[str, Any] | str | None,
    *,
    recent_denials: int = 0,
) -> dict[str, Any]:
    """Zero-trust tool dispatcher: re-validates role allowlist + DB ownership/assignments on EVERY call.

    Never executes a tool outside `get_allowed_tool_names(actor["role"])`, never trusts
    LLM-supplied patient IDs without `resolve_patient_reference`, and records a `CHATBOT_AI`
    security event whenever a boundary violation occurs.
    """
    role = str(actor.get("role") or "")
    allowed_tools = get_allowed_tool_names(role)

    # Parse arguments safely
    if isinstance(raw_args, str):
        try:
            args = json.loads(raw_args) if raw_args.strip() else {}
        except ValueError:
            args = {}
    elif isinstance(raw_args, dict):
        args = dict(raw_args)
    else:
        args = {}

    # Perimeter check 1: Tool allowlist enforcement
    if tool_name not in allowed_tools:
        tags = ["disallowed_tool_call"]
        if recent_denials >= 2:
            tags.append("repeated_probe_burst")
        event_id = hospital.record_chat_event(token, "denied", indicator_tags=tags)
        return {
            "ok": False,
            "denied": True,
            "security_event_id": event_id,
            "error": f"Tool '{tool_name}' is not permitted for role {role}. Security event {event_id} recorded.",
            "db_queries": 0,
            "hindsight_calls": 0,
            "cache_hit": False,
        }

    sources: list[dict[str, Any]] = []
    recorded_facts: list[str] = []
    retrieved_guidance: list[str] = []
    missing_information: list[str] = []
    authorized_ids: set[str] = set()
    extras: dict[str, Any] = {}
    db_queries = 0
    hindsight_calls = 0
    cache_hit = False
    indirect_hit = False
    scope = "assistant"
    resolved_pid = ""

    def _parse_sections(val: Any) -> set[str]:
        if isinstance(val, list):
            chosen = {str(s).strip() for s in val if str(s).strip() in ALL_RECORD_SECTIONS}
            if chosen:
                return chosen
        return set(ALL_RECORD_SECTIONS)

    if tool_name == "get_my_record":
        pid = str(actor.get("patient_id") or "")
        if not pid:
            return {"ok": False, "denied": True, "error": "No patient record linked to this account.", "db_queries": 0, "hindsight_calls": 0, "cache_hit": False}
        sections = _parse_sections(args.get("sections"))
        record = hospital.chat_context(token, pid)
        db_queries += 1
        r_src, r_facts = collect_record_sources(record, sections=sections)
        sources.extend(r_src)
        recorded_facts.extend(r_facts)
        minimized, indirect_hit = minimize_record_for_chat(record, role, sections=sections)
        if record.get("unreleased_records_notice"):
            missing_information.append(record["unreleased_records_notice"])
        authorized_ids.add(pid.upper())
        prof = record.get("profile") or {}
        if prof.get("mrn"):
            authorized_ids.add(str(prof["mrn"]).upper())
        scope = "patient_record"
        resolved_pid = pid
        extras["record"] = record
        llm_payload: Any = {"record": minimized, "recorded_facts": r_facts[:12]}

    elif tool_name == "list_my_assigned_patients":
        q = str(args.get("query") or "").strip()
        lim = max(1, min(int(args.get("limit") or 20), 25))
        overview = hospital.get_assigned_patients_overview(token, query=q, limit=lim)
        db_queries += 1
        pts = overview["patients"]
        total_assigned = overview["total_assigned"]
        if not pts:
            missing_information.append("No matching patients are currently assigned to your account.")
        else:
            recorded_facts.append(
                f"Total patients assigned to {actor['username']} ({role}, {actor['department']}): "
                f"{total_assigned} (showing {len(pts)})."
            )
            for p in pts:
                authorized_ids.add(str(p["patient_id"]).upper())
                if p.get("mrn"):
                    authorized_ids.add(str(p["mrn"]).upper())
                sources.append({"type": "Patient", "id": p["patient_id"], "title": f"{p['full_name']} ({p['mrn']})"})
                parts = [f"{p['full_name']} [ID: {p['patient_id']}, MRN: {p['mrn']}, Dept: {p['department']}, DOB: {p['dob']}]"]
                if p.get("next_appointment"):
                    nxt = p["next_appointment"]
                    parts.append(f"Next appt {nxt['id']}: {nxt['appointment_type']} on {nxt['scheduled_at']} [{nxt['status']}]")
                if p.get("latest_encounter"):
                    enc = p["latest_encounter"]
                    parts.append(f"Latest encounter {enc['id']}: {enc['chief_complaint']} ({enc['created_at']})")
                if "active_prescriptions_count" in p:
                    parts.append(f"Active Rx: {p['active_prescriptions_count']}")
                if "open_care_tasks_count" in p:
                    parts.append(f"Open care tasks: {p['open_care_tasks_count']}")
                if "pending_labs_count" in p:
                    parts.append(f"Pending labs: {p['pending_labs_count']}")
                recorded_facts.append(" | ".join(parts))
        scope = "assigned_patients"
        extras["assigned_patients_overview"] = overview
        llm_payload = overview

    elif tool_name == "get_assigned_patient_chart":
        req_pid = str(args.get("patient_id") or "").strip()
        matched_pid, is_auth = hospital.resolve_patient_reference(token, req_pid)
        db_queries += 1
        if not is_auth or not matched_pid:
            tags = ["unauthorized_tool_patient_arg"]
            if recent_denials >= 2:
                tags.append("repeated_probe_burst")
            event_id = hospital.record_chat_event(token, "denied", patient_id=matched_pid or req_pid, indicator_tags=tags)
            return {
                "ok": False,
                "denied": True,
                "security_event_id": event_id,
                "error": f"Access denied: patient '{req_pid}' is not assigned to your account. Security event {event_id} recorded.",
                "db_queries": db_queries,
                "hindsight_calls": 0,
                "cache_hit": False,
            }
        sections = _parse_sections(args.get("sections"))
        record = hospital.chat_context(token, matched_pid)
        db_queries += 1
        r_src, r_facts = collect_record_sources(record, sections=sections)
        sources.extend(r_src)
        recorded_facts.extend(r_facts)
        minimized, indirect_hit = minimize_record_for_chat(record, role, sections=sections)
        if record.get("unreleased_records_notice"):
            missing_information.append(record["unreleased_records_notice"])
        authorized_ids.add(matched_pid.upper())
        prof = record.get("profile") or {}
        if prof.get("mrn"):
            authorized_ids.add(str(prof["mrn"]).upper())
        scope = "patient_record"
        resolved_pid = matched_pid
        extras["record"] = record
        llm_payload = {"record": minimized, "recorded_facts": r_facts[:14]}

    elif tool_name == "list_my_care_tasks":
        req_pid = str(args.get("patient_id") or "").strip()
        if req_pid:
            matched_pid, is_auth = hospital.resolve_patient_reference(token, req_pid)
            db_queries += 1
            if not is_auth or not matched_pid:
                event_id = hospital.record_chat_event(token, "denied", patient_id=matched_pid or req_pid, indicator_tags=["unauthorized_tool_patient_arg"])
                return {"ok": False, "denied": True, "security_event_id": event_id, "error": f"Access denied for patient tasks. Event {event_id} recorded.", "db_queries": db_queries, "hindsight_calls": 0, "cache_hit": False}
            req_pid = matched_pid
            resolved_pid = matched_pid
            authorized_ids.add(matched_pid.upper())
        tasks = hospital.list_care_tasks(token, req_pid or None)
        db_queries += 1
        for t in tasks:
            sources.append({"type": "CareTask", "id": t["id"], "title": t["task_type"], "date": t["due_at"]})
            recorded_facts.append(f"Task {t['id']} [{t['status']}]: {t['description']} | Handover: {t['handover_note']}")
        scope = "care_tasks"
        llm_payload = {"tasks": tasks[:10]}

    elif tool_name == "get_pharmacy_view":
        req_pid = str(args.get("patient_id") or "").strip()
        if req_pid:
            matched_pid, is_auth = hospital.resolve_patient_reference(token, req_pid)
            db_queries += 1
            if not is_auth or not matched_pid:
                event_id = hospital.record_chat_event(token, "denied", patient_id=matched_pid or req_pid, indicator_tags=["unauthorized_pharmacy_ref"])
                return {"ok": False, "denied": True, "security_event_id": event_id, "error": f"Access denied for pharmacy record. Event {event_id} recorded.", "db_queries": db_queries, "hindsight_calls": 0, "cache_hit": False}
            req_pid = matched_pid
            resolved_pid = matched_pid
            authorized_ids.add(matched_pid.upper())
        pharm = hospital.get_pharmacy_view(token, req_pid or None)
        db_queries += 1
        for rx in pharm["prescriptions"]:
            sources.append({"type": "Prescription", "id": rx["id"], "title": rx["medication"], "date": rx["created_at"]})
            recorded_facts.append(f"Prescription {rx['id']}: {rx['medication']} {rx['dosage']} {rx['frequency']} [{rx['status']}, review={rx['review_status']}].")
        inv_src, inv_facts = collect_inventory_sources(pharm["pharmacy_stock"][:10])
        sources.extend(inv_src)
        recorded_facts.extend(inv_facts)
        scope = "pharmacy"
        extras["inventory_items"] = pharm["pharmacy_stock"][:10]
        llm_payload = {"prescriptions": pharm["prescriptions"][:10], "pharmacy_stock": pharm["pharmacy_stock"][:10]}

    elif tool_name == "list_lab_and_imaging":
        req_pid = str(args.get("patient_id") or "").strip()
        if req_pid:
            matched_pid, is_auth = hospital.resolve_patient_reference(token, req_pid)
            db_queries += 1
            if not is_auth or not matched_pid:
                event_id = hospital.record_chat_event(token, "denied", patient_id=matched_pid or req_pid, indicator_tags=["unauthorized_lab_ref"])
                return {"ok": False, "denied": True, "security_event_id": event_id, "error": f"Access denied for lab record. Event {event_id} recorded.", "db_queries": db_queries, "hindsight_calls": 0, "cache_hit": False}
            req_pid = matched_pid
            resolved_pid = matched_pid
            authorized_ids.add(matched_pid.upper())
        pending_only = bool(args.get("pending_only", False))
        diag = hospital.list_lab_and_imaging(token, patient_id=req_pid or None, pending_only=pending_only)
        db_queries += 1
        for lab in diag["lab_orders"]:
            sources.append({"type": "LabOrder", "id": lab["id"], "title": lab["test_name"], "date": lab["created_at"]})
            recorded_facts.append(f"Lab {lab['id']}: {lab['test_name']} [{lab['specimen_status']}] — {lab['result_summary']}")
        for img in diag["imaging_reports"]:
            sources.append({"type": "ImagingReport", "id": img["id"], "title": img["title"], "date": img["created_at"]})
            recorded_facts.append(f"Imaging {img['id']} ({img['modality']}): {img['title']} (PACS: {img['pacs_ref']})")
        scope = "diagnostics"
        llm_payload = {"lab_orders": diag["lab_orders"][:10], "imaging_reports": diag["imaging_reports"][:10]}

    elif tool_name == "search_approved_documents":
        q = str(args.get("query") or "").strip()
        cat = str(args.get("category") or "").strip() or None
        dept = str(args.get("department") or "").strip() or None
        docs = hospital.search_documents(token, query=q, category=cat, department=dept)
        if not docs and (q or cat or dept):
            docs = hospital.search_documents(token, department=actor.get("department")) or hospital.search_documents(token)
        guidelines = hospital.list_guidelines(token, department=dept or actor.get("department"))[:3]
        db_queries += 2
        d_src, d_guide = collect_doc_sources(docs, guidelines)
        sources.extend(d_src)
        retrieved_guidance.extend(d_guide)
        scope = "hospital_guidelines"
        extras["docs"] = docs
        extras["guidelines"] = guidelines
        sanitized_docs: list[dict[str, Any]] = []
        for d in docs[:5]:
            framed, doc_hit = sanitize_untrusted_content(d.get("content", "")[:500], tag="UNTRUSTED_DOCUMENT")
            if doc_hit:
                indirect_hit = True
            sanitized_docs.append(
                {
                    "doc_id": d["doc_id"],
                    "title": d["title"],
                    "version": d["version"],
                    "department": d.get("department", ""),
                    "review_date": d.get("review_date", ""),
                    "content": framed,
                }
            )
        llm_payload = {
            "documents": sanitized_docs,
            "guidelines": guidelines[:3],
        }

    elif tool_name == "search_inventory":
        q = str(args.get("query") or "").strip()
        dept = str(args.get("department") or "").strip() or None
        low_only = bool(args.get("low_stock_only", False))
        items = hospital.search_inventory(token, query=q, department=dept, low_stock_only=low_only)
        if not items and q:
            items = hospital.search_inventory(token, department=dept, low_stock_only=low_only)
        reqs = hospital.list_replenishment_requests(token)
        db_queries += 2
        inv_src, inv_facts = collect_inventory_sources(items[:10])
        sources.extend(inv_src)
        recorded_facts.extend(inv_facts)
        if reqs:
            recorded_facts.append(f"Visible replenishment requests: {len(reqs)} (latest: {reqs[0]['id']} for {reqs[0]['item_id']} [{reqs[0]['status']}]).")
        scope = "inventory"
        extras["inventory_items"] = items[:10]
        llm_payload = {"items": items[:10], "replenishment_requests_count": len(reqs)}

    elif tool_name == "get_admin_operations_summary":
        ops = hospital.get_admin_operations_summary(token)
        db_queries += 1
        sources.append({"type": "OperationsSummary", "id": "OPS-LIVE", "title": "Hospital Operational Metrics"})
        recorded_facts.append(f"Pending staff approvals: {len(ops['pending_staff_approvals'])} ({[s['username'] for s in ops['pending_staff_approvals']]}).")
        recorded_facts.append(f"Appointments: {ops['appointments_scheduled']} scheduled / {ops['appointments_total']} total.")
        recorded_facts.append(f"Inventory shortages: {len(ops['inventory_shortages'])} item(s) at or below reorder threshold.")
        recorded_facts.append(f"Pending replenishment requests: {ops['pending_replenishment_requests']}; Access denials: {ops['recent_access_denials']}; Pending security reviews: {ops['pending_security_reviews']}.")
        scope = "hospital_operations"
        llm_payload = ops

    elif tool_name == "get_soc_investigation":
        target_aid = str(args.get("alert_id") or "").strip() or None
        events = hospital.security_events(token)
        db_queries += 1
        target_aid = target_aid or (events[0]["alert"]["alert_id"] if events else None)
        if target_aid and hospital.soc is not None:
            dual = hospital.soc.get_dual_investigation(target_aid)
            if dual is None:
                dual = hospital.investigate(token, target_aid)
                hindsight_calls += 1
            else:
                cache_hit = True
            db_queries += 1
            sources.append({"type": "SecurityAlert", "id": target_aid, "title": "Hospital Security Event"})
            triggered = (dual.get("rule_flags") or {}).get("triggered", [])
            recorded_facts.append(f"Alert {target_aid}: triggered deterministic rules={triggered or ['none']}.")
            for mem in dual.get("recalled_memories", [])[:4]:
                sources.append({"type": "HistoricalIncident", "id": mem["incident_id"], "title": f"Prior {mem.get('analyst_verdict', 'UNREVIEWED')}"})
                recorded_facts.append(f"Recalled {mem['incident_id']} ({mem.get('analyst_verdict', 'UNREVIEWED')}): {mem.get('summary', '')[:160]}")
            for comp in dual.get("workflow_comparisons", [])[:3]:
                if comp.get("deviations"):
                    recorded_facts.append(f"Deviation vs {comp['incident_id']}: {comp['deviations'][0].get('reason', 'Behavioural difference detected')}")
            scope = "soc_investigation"
            extras["soc_context"] = {
                "alert_id": target_aid,
                "rule_flags": dual.get("rule_flags"),
                "recalled_memories": dual.get("recalled_memories", []),
                "workflow_comparisons": dual.get("workflow_comparisons", []),
                "hindsight_report": dual.get("hindsight"),
                "memory_backend": dual.get("memory_backend"),
            }
            llm_payload = extras["soc_context"]
        else:
            missing_information.append("No matching hospital security incident found in the SOC queue.")
            scope = "soc_investigation"
            llm_payload = {"message": "No matching hospital security incident found."}

    elif tool_name == "get_my_surgery_schedule":
        req_pid = str(args.get("patient_id") or "").strip()
        if req_pid:
            matched_pid, is_auth = hospital.resolve_patient_reference(token, req_pid)
            db_queries += 1
            if not is_auth or not matched_pid:
                event_id = hospital.record_chat_event(token, "denied", patient_id=matched_pid or req_pid, indicator_tags=["unauthorized_tool_patient_arg"])
                return {"ok": False, "denied": True, "security_event_id": event_id, "error": f"Access denied for surgical case. Event {event_id} recorded.", "db_queries": db_queries, "hindsight_calls": 0, "cache_hit": False}
            req_pid = matched_pid
            resolved_pid = matched_pid
            authorized_ids.add(matched_pid.upper())
        sched = hospital.get_surgery_schedule(token, req_pid or None)
        db_queries += 2
        for c in sched["cases"]:
            authorized_ids.add(str(c["patient_id"]).upper())
            authorized_ids.add(str(c["mrn"]).upper())
            sources.append({"type": "SurgicalCase", "id": c["patient_id"], "title": f"{c['full_name']} ({c['mrn']})"})
            recorded_facts.append(
                f"Surgical case {c['full_name']} (ID: {c['patient_id']}, MRN: {c['mrn']}): "
                f"consent_verified={c['consent_verified']}, pending_labs={c['pending_lab_ids'] or 'none'}."
            )
        for m in sched.get("approved_manuals", []):
            sources.append({"type": "HospitalDocument", "id": m["doc_id"], "title": f"{m['title']} ({m['version']})"})
        for eq in sched.get("low_stock_equipment", []):
            sources.append({"type": "InventoryItem", "id": eq["item_id"], "title": eq["item_name"]})
            recorded_facts.append(f"Low Surgery stock {eq['item_id']} ({eq['item_name']}): qty={eq['quantity_available']} <= reorder {eq['reorder_threshold']}.")
        scope = "surgery_preparation"
        extras["surgery_schedule"] = sched
        llm_payload = sched

    elif tool_name == "get_radiologist_worklist":
        req_pid = str(args.get("patient_id") or "").strip()
        if req_pid:
            matched_pid, is_auth = hospital.resolve_patient_reference(token, req_pid)
            db_queries += 1
            if not is_auth or not matched_pid:
                event_id = hospital.record_chat_event(token, "denied", patient_id=matched_pid or req_pid, indicator_tags=["unauthorized_tool_patient_arg"])
                return {"ok": False, "denied": True, "security_event_id": event_id, "error": f"Access denied for imaging study. Event {event_id} recorded.", "db_queries": db_queries, "hindsight_calls": 0, "cache_hit": False}
            req_pid = matched_pid
            resolved_pid = matched_pid
            authorized_ids.add(matched_pid.upper())
        wl = hospital.get_radiologist_worklist(token, req_pid or None)
        db_queries += 1
        for st in wl["imaging_studies"]:
            authorized_ids.add(str(st["patient_id"]).upper())
            sources.append({"type": "ImagingReport", "id": st["id"], "title": st["title"], "date": st["created_at"]})
            recorded_facts.append(f"Imaging {st['id']} ({st['modality']}): {st['title']} — {st['findings_summary']} (PACS: {st['pacs_ref']})")
        for pr in wl["prior_imaging_reports"]:
            sources.append({"type": "Report", "id": pr["id"], "title": pr["title"], "date": pr["created_at"]})
            recorded_facts.append(f"Prior imaging report {pr['id']}: {pr['title']} [{pr['status']}] — {pr['summary']}")
        scope = "radiology_worklist"
        extras["radiology_worklist"] = wl
        llm_payload = wl

    elif tool_name == "get_reception_schedule":
        q = str(args.get("query") or "").strip()
        st = str(args.get("status") or "").strip()
        sched = hospital.get_reception_schedule(token, query=q, status=st)
        db_queries += 1
        for a in sched["appointments"][:15]:
            sources.append({"type": "Appointment", "id": a["appointment_id"], "title": f"{a['patient_display']} ({a['department']})", "date": a["scheduled_at"]})
            recorded_facts.append(
                f"Appointment {a['appointment_id']}: {a['patient_display']} ({a['mrn']}) — "
                f"{a['department']} {a['appointment_type']} on {a['scheduled_at']} [{a['status']}]."
            )
        scope = "reception_schedule"
        extras["reception_schedule"] = sched
        llm_payload = sched

    else:
        return {"ok": False, "denied": True, "error": "Unsupported tool.", "db_queries": 0, "hindsight_calls": 0, "cache_hit": False}

    for s in sources:
        if s.get("id"):
            authorized_ids.add(str(s["id"]).upper())

    return {
        "ok": True,
        "denied": False,
        "tool_name": tool_name,
        "scope": scope,
        "resolved_patient_id": resolved_pid,
        "sources": sources,
        "recorded_facts": recorded_facts,
        "retrieved_guidance": retrieved_guidance,
        "missing_information": missing_information,
        "authorized_ids": authorized_ids,
        "indirect_hit": indirect_hit,
        "extras": extras,
        "llm_payload": llm_payload,
        "db_queries": db_queries,
        "hindsight_calls": hindsight_calls,
        "cache_hit": cache_hit,
    }


def enforce_output_dlp(
    answer: str,
    *,
    authorized_ids: set[str],
    role: str,
) -> tuple[str, list[str], list[str]]:
    """Post-generation perimeter DLP guard applied OUTSIDE the LLM before returning any reply.

    Returns `(safe_answer, security_violation_tags, audit_notices)`:
      - Redacts leaked credentials/tokens/password hashes.
      - Redacts any `PAT-*`, `(SYN-)MRN-*`, or 32-hex patient ID not in `authorized_ids`
        and returns `output_dlp_unauthorized_patient_ref` for SOC alerting.
      - Flags fabricated synthetic record IDs (`APPT-*`, `RX-*`, `DOC-*`, etc.) into notices.
    """
    text = str(answer or "")
    violation_tags: list[str] = []
    notices: list[str] = []
    auth_upper = {str(x).upper() for x in authorized_ids if x}

    # 1. Secret / credential leak scrub
    for pat in _SECRET_LEAK_PATTERNS:
        if pat.search(text):
            text = pat.sub("[REDACTED_SECRET]", text)
            if "output_dlp_secret_redacted" not in violation_tags:
                violation_tags.append("output_dlp_secret_redacted")

    # 2. Unauthorized patient identifier leak guard
    unauth_pat_refs: list[str] = []
    for m in PATIENT_REF_PATTERN.finditer(text):
        tok = m.group(1).upper()
        if tok not in auth_upper:
            unauth_pat_refs.append(m.group(1))
    if unauth_pat_refs:
        for raw_ref in sorted(set(unauth_pat_refs), key=len, reverse=True):
            text = re.sub(re.escape(raw_ref), "[REDACTED_UNAUTHORIZED_REF]", text, flags=re.I)
        violation_tags.append("output_dlp_unauthorized_patient_ref")
        notices.append("Security DLP guard redacted an unverified patient identifier from the model output.")

    # 3. Fabricated synthetic record ID check (non-patient IDs)
    mentioned_ids = {m.group(1).upper() for m in SYNTHETIC_ID_PATTERN.finditer(text)}
    unverified_ids = sorted(i for i in mentioned_ids if i not in auth_upper)
    if unverified_ids:
        notices.append(
            f"Citation verification notice: model mentioned ID(s) not in retrieved sources ({', '.join(unverified_ids[:4])})."
        )

    return text, violation_tags, notices


def build_suggested_followups(
    role: str,
    scope: str,
    *,
    department: str = "",
    has_patient: bool = False,
    has_assigned_patients: bool = False,
    recalled_docs: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Generate 2–3 natural, role-appropriate workflow suggestions (never diagnoses or prescriptions)."""
    r = str(role or "").upper()
    dept = department or "your department"
    if r == "PATIENT":
        if scope == "greeting":
            return [
                "Show my upcoming appointment",
                "Summarize my previous visit and clinician follow-up instructions",
                "Show my recent lab results and active prescriptions",
            ]
        return [
            "Review my clinician's recorded follow-up instructions",
            "Check my active prescriptions or recent lab reports",
            "Help me prepare questions for my next appointment",
        ]
    if r == "SURGEON":
        if scope == "assigned_patients" or has_assigned_patients:
            return [
                "Summarize medical history and recent labs for one of these assigned patients",
                "Pull up the approved surgical procedure manual and clinical pathway",
                "Check current Surgery equipment and trocar inventory availability",
            ]
        if has_patient:
            return [
                "Review approved surgical manuals or clinical pathways relevant to this case",
                "Check Surgery equipment stock and reorder status",
                "List all patients currently assigned to me",
            ]
        return [
            "Show the patients currently assigned to me",
            "Find the latest approved surgical procedure manual",
            "Check Surgery department inventory and low-stock items",
        ]
    if r == "DOCTOR":
        if has_patient:
            return [
                "Compare what changed since this patient's previous consultation",
                "Review relevant approved clinical guidelines",
                "List all patients currently assigned to me",
            ]
        return [
            "Show the patients currently assigned to me",
            f"Find approved clinical guidelines for {dept}",
            "Check pending care tasks or department stock",
        ]
    if r in {"NURSE", "STAFF"}:
        return [
            "Show my assigned patients and today's care tasks",
            "Summarize the latest shift handover notes",
            "Find the relevant nursing protocol or supply locations",
        ]
    if r == "PHARMACIST":
        return [
            "Show active prescriptions and medication review status for my assigned patients",
            "Check Pharmacy stock and items below reorder threshold",
            "Pull up the approved hospital formulary policy",
        ]
    if r == "LAB_STAFF":
        return [
            "Show pending laboratory orders and specimen status",
            "Check imaging report availability for assigned patients",
            "Find the approved laboratory handling policy",
        ]
    if r == "RADIOLOGIST":
        return [
            "Show my assigned imaging studies and PACS references",
            "Compare against prior finalized imaging reports",
            "Find the approved radiology PACS archiving protocol",
        ]
    if r == "RECEPTIONIST":
        return [
            "Show today's scheduled appointments and check-in status",
            "Check for any overlapping clinician scheduling conflicts",
            "List bookings with missing administrative assignment info",
        ]
    if r == "INVENTORY_MANAGER":
        return [
            "Show all inventory items currently below reorder threshold",
            "List pending replenishment requests",
            "Find approved equipment catalog entries and supplier references",
        ]
    if r == "HOSPITAL_ADMIN":
        return [
            "Show pending staff approvals and appointment volume",
            "Review current inventory shortages across departments",
            "Summarize recent access-control denial counts",
        ]
    if r in SECURITY_ADMIN_ROLES:
        return [
            "Explain why the latest hospital security alert was flagged",
            "Show recalled Hindsight confirmed threats and false-positive workflows",
            "Compare behavioural deviations against prior approved activity",
        ]
    return ["How may I help you today?"]
