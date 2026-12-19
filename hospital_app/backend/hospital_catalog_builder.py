"""Authoritative synthetic hospital catalog (departments, approved documents, inventory, integrations).

Generates and loads `data/hospital_catalog.json` so every local SQLite database
starts with realistic, internally consistent hospital knowledge and operations data
(14 departments, 24 versioned documents, 42 inventory items, 10 guidelines, 6 integrations).
All records are 100% synthetic with zero credentials or real patient data.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CATALOG_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "hospital_catalog.json"

ALL_STAFF_ROLES = [
    "DOCTOR", "SURGEON", "NURSE", "PHARMACIST", "LAB_STAFF",
    "INVENTORY_MANAGER", "HOSPITAL_ADMIN", "ADMIN", "STAFF",
]
CLINICAL_ROLES = ["DOCTOR", "SURGEON", "NURSE", "STAFF"]


def build_default_catalog() -> dict[str, Any]:
    """Construct the canonical vast synthetic hospital catalog deterministically."""
    departments = [
        {"id": "dept-genmed", "name": "General Medicine", "code": "GENMED", "description": "Primary inpatient and outpatient medicine"},
        {"id": "dept-rad", "name": "Radiology", "code": "RAD", "description": "Diagnostic imaging and internal PACS workflows"},
        {"id": "dept-surg", "name": "Surgery", "code": "SURG", "description": "Surgical theatres, pre-op/post-op pathways, sterile supply"},
        {"id": "dept-card", "name": "Cardiology", "code": "CARD", "description": "Non-invasive cardiology, cath lab, and telemetry"},
        {"id": "dept-onc", "name": "Oncology", "code": "ONC", "description": "Synthetic medical oncology and infusion pathways"},
        {"id": "dept-neuro", "name": "Neurology", "code": "NEURO", "description": "Stroke protocols, EEG, and neuro-monitoring"},
        {"id": "dept-er", "name": "Emergency", "code": "ER", "description": "Acute triage and emergency stabilization"},
        {"id": "dept-icu", "name": "Intensive Care", "code": "ICU", "description": "Critical care monitoring and ventilator support"},
        {"id": "dept-peds", "name": "Pediatrics", "code": "PEDS", "description": "Pediatric inpatient and developmental outpatient care"},
        {"id": "dept-pharm", "name": "Pharmacy", "code": "PHARM", "description": "Formulary governance, medication review, sterile stock"},
        {"id": "dept-lab", "name": "Laboratory", "code": "LAB", "description": "Clinical chemistry, hematology, specimen processing"},
        {"id": "dept-mat", "name": "Materials Management", "code": "MAT", "description": "Hospital equipment catalog, stock, and replenishment"},
        {"id": "dept-admin", "name": "Hospital Administration", "code": "HADM", "description": "Operational oversight and staffing management"},
        {"id": "dept-sec", "name": "Security", "code": "SEC", "description": "Hospital Cybersecurity Operations Centre"},
    ]

    integrations = [
        {"id": "int-pacs-internal", "name": "Internal PACS Archive", "domain": "pacs.hospital.internal", "allowed_categories": ["imaging_metadata", "encounter_summary"], "requires_approval": False, "active": True, "mock_endpoint": "mock://pacs.hospital.internal/v1/archive"},
        {"id": "int-lab-partner", "name": "Synthetic Reference Lab Sync", "domain": "lab-partner.hospital.local", "allowed_categories": ["lab_summary", "observation_metadata"], "requires_approval": True, "active": True, "mock_endpoint": "mock://lab-partner.hospital.local/v1/results"},
        {"id": "int-fhir-gateway", "name": "Internal FHIR Exchange", "domain": "fhir.hospital.internal", "allowed_categories": ["encounter_summary", "observation_metadata"], "requires_approval": True, "active": True, "mock_endpoint": "mock://fhir.hospital.internal/r4/Bundle"},
        {"id": "int-pharm-sync", "name": "Central Pharmacy Formulary Sync", "domain": "pharmacy-sync.hospital.local", "allowed_categories": ["formulary_usage", "stock_audit"], "requires_approval": True, "active": True, "mock_endpoint": "mock://pharmacy-sync.hospital.local/v1/sync"},
        {"id": "int-rad-qa", "name": "Radiology QA Registry (Internal)", "domain": "radiology-qa.hospital.internal", "allowed_categories": ["imaging_metadata", "deid_qa_metrics"], "requires_approval": True, "active": True, "mock_endpoint": "mock://radiology-qa.hospital.internal/v1/qa"},
        {"id": "int-pub-health", "name": "De-Identified Public Health Feed", "domain": "public-health-deid.hospital.local", "allowed_categories": ["aggregate_counts", "deid_syndromic"], "requires_approval": True, "active": True, "mock_endpoint": "mock://public-health-deid.hospital.local/v1/report"},
    ]

    guidelines = [
        {"id": "gl-mtx-01", "department": "Oncology", "title": "Methotrexate Renal Dosing Guideline (Synthetic)", "summary": "Review baseline renal function (eGFR/CrCl) and scheduled lab monitoring prior to cycle review. Advisory reference only.", "reference_code": "GL-MTX-01"},
        {"id": "gl-rad-02", "department": "Radiology", "title": "Scheduled PACS Archive Window Policy", "summary": "Authorized nightly imaging metadata archives target pacs.hospital.internal only between 01:00 and 04:00 UTC.", "reference_code": "GL-RAD-02"},
        {"id": "gl-er-03", "department": "Emergency", "title": "Acute Triage Handoff Checklist (Synthetic)", "summary": "Verify patient identity, assigned care team, vital trend summary, and documented symptom intake before handoff.", "reference_code": "GL-ER-03"},
        {"id": "gl-card-04", "department": "Cardiology", "title": "Chest Pain Telemetry Observation Pathway (Synthetic)", "summary": "Serial synthetic troponin panel timing, ECG review checklist, and telemetry alarm escalation workflow.", "reference_code": "GL-CARD-04"},
        {"id": "gl-surg-05", "department": "Surgery", "title": "Pre-Operative Time-Out & Sterile Kit Verification", "summary": "Confirm surgical consent, site marking, sterile kit lot numbers (INV-SURG-101/102), and blood bank readiness prior to incision.", "reference_code": "GL-SURG-05"},
        {"id": "gl-icu-06", "department": "Intensive Care", "title": "ICU Ventilator Weaning & Daily Rounds Checklist", "summary": "Document daily spontaneous breathing readiness, sedation target, and interdisciplinary nursing sign-off.", "reference_code": "GL-ICU-06"},
        {"id": "gl-neuro-07", "department": "Neurology", "title": "Acute Stroke Rapid Imaging Coordination (Synthetic)", "summary": "Coordinate urgent CT head imaging, neurology consult paging, and specimen intake without delaying care.", "reference_code": "GL-NEURO-07"},
        {"id": "gl-peds-08", "department": "Pediatrics", "title": "Weight-Based Pediatric Dosing Double-Check Policy", "summary": "Require documented weight in kilograms and independent pharmacist verification for all pediatric medication reviews.", "reference_code": "GL-PEDS-08"},
        {"id": "gl-pharm-09", "department": "Pharmacy", "title": "High-Alert Medication Verification Standard", "summary": "Anticoagulants, oncology agents, and concentrated electrolytes require dual clinician-pharmacist verification.", "reference_code": "GL-PHARM-09"},
        {"id": "gl-lab-10", "department": "Laboratory", "title": "Critical Lab Value Callback & Escalation Policy", "summary": "Critical diagnostic values require direct clinician verbal read-back and audit log recording prior to portal release.", "reference_code": "GL-LAB-10"},
    ]

    documents = [
        {"doc_id": "DOC-SURG-001", "title": "Laparoscopic Cholecystectomy Procedure Manual (Synthetic)", "category": "procedure_manual", "department": "Surgery", "version": "v3.2", "owner": "Surgical Governance Committee", "review_date": "2026-09-01", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE"], "sections": ["1. Pre-Op Verification", "2. Required Sterile Equipment", "3. Requisition & Sign-Off"], "content": "Synthetic surgical reference manual. Required equipment: Laparoscopic Tower Set (INV-SURG-101) and Sterile Trocar Procedure Kit (INV-SURG-102). Materials must be requisitioned via Materials Management 24 hours prior to theatre slot and verified by OR charge nurse. Clinical decisions remain with the attending surgeon."},
        {"doc_id": "DOC-SURG-002", "title": "Orthopedic Arthroscopy Theatre Setup Manual (Synthetic)", "category": "procedure_manual", "department": "Surgery", "version": "v2.5", "owner": "Orthopedic Surgery Board", "review_date": "2026-08-20", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE"], "sections": ["1. Arthroscopy Tower Check", "2. Irrigation & Drape Kit", "3. Post-Op Recovery Handoff"], "content": "Verify Arthroscopy Irrigation Pump (INV-SURG-104) calibration and Sterile Orthopedic Drape Pack (INV-SURG-105) stock prior to case booking. Submit replenishment requests through Materials Management Desk ext. 4410."},
        {"doc_id": "DOC-SURG-003", "title": "Emergency Appendectomy Rapid Prep Pathway (Synthetic)", "category": "clinical_pathway", "department": "Surgery", "version": "v1.9", "owner": "Acute Care Surgery", "review_date": "2026-10-05", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE"], "sections": ["1. ER-to-OR Handoff", "2. Lab & Imaging Prerequisites", "3. Sterile Instrument Checklist"], "content": "Confirm CBC/coagulation lab order status, ultrasound/CT availability in internal PACS, and availability of Electrosurgical Grounding Pads (INV-SURG-103) and Laparoscopic Stapler Cartridge (INV-SURG-106)."},
        {"doc_id": "DOC-SURG-CASE-01", "title": "De-Identified Surgical Pathway Case Summary #CS-204", "category": "case_summary", "department": "Surgery", "version": "v1.0", "owner": "Department of Surgery Peer Review", "review_date": "2026-08-15", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "SURGEON"], "sections": ["Anonymized Presentation", "Approved Pathway Outcome", "Lessons Learned"], "content": "De-identified synthetic peer-review summary (zero patient identifiers). Standard laparoscopic pathway completed with pre-verified sterile kit availability and routine post-op nursing handover within 4 hours."},
        {"doc_id": "DOC-SURG-CASE-02", "title": "De-Identified Complex Hernia Repair Case Summary #CS-219", "category": "case_summary", "department": "Surgery", "version": "v1.1", "owner": "Department of Surgery Peer Review", "review_date": "2026-09-12", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "SURGEON"], "sections": ["Pre-Op Risk Profile", "Mesh & Equipment Coordination", "Post-Op Monitoring"], "content": "De-identified synthetic surgical summary. Early materials coordination prevented sterile mesh shortage; documented follow-up instructions reduced unplanned readmission risk."},
        {"doc_id": "DOC-CARD-001", "title": "Cardiac Catheterization Lab Safety & Prep Manual (Synthetic)", "category": "procedure_manual", "department": "Cardiology", "version": "v4.0", "owner": "Interventional Cardiology Committee", "review_date": "2026-10-10", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE"], "sections": ["1. Pre-Cath Renal & Allergy Check", "2. Radial Access Kit", "3. Hemostasis Monitoring"], "content": "Verify Radial Arterial Access Kit (INV-CARD-601), Contrast Injector Syringe Pack (INV-CARD-602), and baseline renal panel prior to lab transport. Attending cardiologist directs all clinical interventions."},
        {"doc_id": "DOC-CARD-CASE-01", "title": "De-Identified Telemetry Escalation Case Summary #CC-112", "category": "case_summary", "department": "Cardiology", "version": "v1.0", "owner": "Cardiology Quality Board", "review_date": "2026-07-30", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "SURGEON"], "sections": ["Telemetry Alert Pattern", "Structured Nursing Handover", "Outcome"], "content": "De-identified synthetic cardiology review demonstrating timely nurse-to-cardiologist SBAR escalation and documented medication reconciliation."},
        {"doc_id": "DOC-ONC-001", "title": "Oncology Infusion Safety & Extravasation Protocol (Synthetic)", "category": "clinical_pathway", "department": "Oncology", "version": "v3.1", "owner": "Oncology Clinical Governance", "review_date": "2026-09-25", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "NURSE", "PHARMACIST"], "sections": ["1. Pre-Infusion Lab Thresholds", "2. Dual Pharmacy Verification", "3. Spill Kit Location"], "content": "Confirm verified CBC/renal labs and pharmacist chemotherapy check before infusion. Closed-System Transfer Devices (INV-ONC-701) and Spill Kits (INV-ONC-702) are stocked in Oncology Infusion Bay 1."},
        {"doc_id": "DOC-ONC-CASE-01", "title": "De-Identified Hematology Regimen Monitoring Case #ONC-088", "category": "case_summary", "department": "Oncology", "version": "v1.0", "owner": "Oncology Peer Review", "review_date": "2026-08-05", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "SURGEON"], "sections": ["Cycle Monitoring", "Renal Adjustment Reference", "Follow-Up"], "content": "De-identified synthetic oncology review highlighting adherence to GL-MTX-01 renal monitoring and clear patient follow-up instructions."},
        {"doc_id": "DOC-NEURO-001", "title": "Acute Stroke Code Activation & Imaging Workflow (Synthetic)", "category": "clinical_pathway", "department": "Neurology", "version": "v2.8", "owner": "Stroke Center Committee", "review_date": "2026-10-01", "classification": "INTERNAL_CLINICAL", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE", "LAB_STAFF"], "sections": ["1. Door-to-CT Checklist", "2. Lab Coagulation Priority", "3. Neuro-ICU Transfer"], "content": "Immediate CT scanner priority notification to Radiology, stat coagulation panel intake in Laboratory, and structured handover to Neuro-ICU nursing team."},
        {"doc_id": "DOC-ICU-001", "title": "ICU Central Line Maintenance & Sepsis Bundle (Synthetic)", "category": "clinical_pathway", "department": "Intensive Care", "version": "v3.4", "owner": "Critical Care Committee", "review_date": "2026-10-12", "classification": "INTERNAL_CLINICAL", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE", "PHARMACIST"], "sections": ["1. Sterile Barrier Dressing", "2. Blood Culture Collection", "3. Daily Line Necessity Review"], "content": "Use Central Line Dressing Kits (INV-ICU-801) and Arterial Pressure Transducer Sets (INV-ICU-802). Document daily line necessity during morning multidisciplinary rounds."},
        {"doc_id": "DOC-ICU-CASE-01", "title": "De-Identified Ventilator Weaning Success Case #ICU-301", "category": "case_summary", "department": "Intensive Care", "version": "v1.0", "owner": "Critical Care Quality Group", "review_date": "2026-09-03", "classification": "CLINICAL_RESTRICTED", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE"], "sections": ["Readiness Screening", "Respiratory Therapy Coordination", "Discharge Summary"], "content": "De-identified synthetic ICU summary illustrating coordinated spontaneous breathing trial documentation and safe step-down transition."},
        {"doc_id": "DOC-ER-001", "title": "Emergency Department Trauma & Mass-Triage Protocol (Synthetic)", "category": "procedure_manual", "department": "Emergency", "version": "v2.7", "owner": "Emergency Medicine Council", "review_date": "2026-10-18", "classification": "INTERNAL_CLINICAL", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE", "STAFF"], "sections": ["1. Triage Acuity Levels", "2. Trauma Bay Stock", "3. Escalation Directory"], "content": "Trauma Bay 1 maintains Rapid Infuser Cassettes (INV-ER-901) and Airway Intubation Kits (INV-ER-902). Contact Surgical On-Call pager ext. 4100 for Level-1 activations."},
        {"doc_id": "DOC-PEDS-001", "title": "Pediatric Inpatient Safety & Family Handoff Protocol (Synthetic)", "category": "nursing_protocol", "department": "Pediatrics", "version": "v2.0", "owner": "Pediatrics Clinical Council", "review_date": "2026-09-14", "classification": "INTERNAL_CLINICAL", "allowed_roles": ["DOCTOR", "NURSE", "PHARMACIST"], "sections": ["1. Weight Verification", "2. Pediatric IV Pumps", "3. Parent Discharge Education"], "content": "Confirm current kilogram weight before medication review and verify Pediatric Micro-Drip IV Sets (INV-PEDS-950) at bedside."},
        {"doc_id": "DOC-NURS-001", "title": "Inpatient Shift Handover & Care Protocol (Synthetic)", "category": "nursing_protocol", "department": "Radiology", "version": "v2.4", "owner": "Chief Nursing Office", "review_date": "2026-10-01", "classification": "INTERNAL_CLINICAL", "allowed_roles": CLINICAL_ROLES, "sections": ["1. SBAR Verification", "2. Pending Diagnostics Check", "3. Supply Room Access"], "content": "Verify assigned patient roster, pending diagnostic checks, and latest recorded handover note at shift change. Standard bedside supplies are located in Ward B Supply Room (INV-NURS-201)."},
        {"doc_id": "DOC-NURS-002", "title": "Fall Prevention & Pressure Injury Assessment Protocol", "category": "nursing_protocol", "department": "General Medicine", "version": "v3.0", "owner": "Chief Nursing Office", "review_date": "2026-09-28", "classification": "INTERNAL_CLINICAL", "allowed_roles": CLINICAL_ROLES, "sections": ["1. Admission Risk Score", "2. Hourly Rounding", "3. Escalation Triggers"], "content": "Document mobility status at admission and shift change; verify Bedside Fall-Alert Sensors (INV-NURS-203) in General Medicine Ward A."},
        {"doc_id": "DOC-PHARM-001", "title": "Hospital Formulary & Medication Handling Policy (Synthetic)", "category": "formulary_policy", "department": "Pharmacy", "version": "v4.1", "owner": "Pharmacy & Therapeutics Committee", "review_date": "2026-10-15", "classification": "INTERNAL_CLINICAL", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE", "PHARMACIST"], "sections": ["1. Formulary Tiering", "2. Verification Before Dispensing", "3. Controlled Stock Audit"], "content": "All medication orders require licensed clinician authorization and pharmacist verification status before dispensing. Synthetic Vitamin D3 (INV-PHARM-301), Synthetic Omeprazole (INV-PHARM-302), and Synthetic Metformin (INV-PHARM-303) are Tier-1 formulary items in Central Pharmacy Vault A."},
        {"doc_id": "DOC-PHARM-002", "title": "Sterile Compounding & Cold-Chain Storage Standard (Synthetic)", "category": "formulary_policy", "department": "Pharmacy", "version": "v2.2", "owner": "Pharmacy Operations", "review_date": "2026-10-04", "classification": "INTERNAL_CLINICAL", "allowed_roles": ["PHARMACIST", "INVENTORY_MANAGER", "HOSPITAL_ADMIN"], "sections": ["1. Cleanroom Temperature Logs", "2. Biologic Cold Vault", "3. Lot Expiry Rotation"], "content": "Inspect Cold-Chain Biologic Storage Monitors (INV-PHARM-305) twice daily; log temperature excursions to Pharmacy Director and Materials Management."},
        {"doc_id": "DOC-LAB-001", "title": "Clinical Laboratory Specimen & Release Policy (Synthetic)", "category": "lab_policy", "department": "Laboratory", "version": "v2.1", "owner": "Pathology & Diagnostics Board", "review_date": "2026-09-20", "classification": "INTERNAL_CLINICAL", "allowed_roles": ["DOCTOR", "SURGEON", "NURSE", "LAB_STAFF"], "sections": ["1. Specimen Intake", "2. Quality Control", "3. Patient Result Release Rules"], "content": "Specimens transition through RECEIVED -> IN_ANALYSIS -> VERIFIED. Sensitive or preliminary diagnostic panels remain unreleased (released=0) to patient portals until clinician verification completes."},
        {"doc_id": "DOC-LAB-002", "title": "Diagnostic Imaging PACS Retention & Quality Manual (Synthetic)", "category": "lab_policy", "department": "Radiology", "version": "v1.7", "owner": "Radiology Informatics", "review_date": "2026-09-30", "classification": "INTERNAL_CLINICAL", "allowed_roles": ["DOCTOR", "SURGEON", "LAB_STAFF", "ADMIN"], "sections": ["1. Approved Internal Archive", "2. Ultrasound Maintenance", "3. External Export Controls"], "content": "All DICOM imaging archives route strictly to pacs.hospital.internal. Portable Ultrasound Probe Units (INV-RAD-501) require quarterly biomedical calibration. External domain transfers require explicit admin approval."},
        {"doc_id": "DOC-MAT-001", "title": "Hospital Materials Requisition & Equipment Maintenance Policy", "category": "equipment_catalog", "department": "Materials Management", "version": "v1.8", "owner": "Materials Management Office", "review_date": "2026-11-01", "classification": "INTERNAL_OPERATIONAL", "allowed_roles": ALL_STAFF_ROLES, "sections": ["1. Requisition Workflow", "2. Reorder Threshold Alerts", "3. Biomedical Maintenance"], "content": "Staff submit replenishment requests specifying Item ID, quantity, and department. Requests require explicit Inventory Manager or Hospital Administrator approval before supplier dispatch. Contact Materials Management Desk (ext. 4410) for urgent surgical kit staging."},
        {"doc_id": "DOC-MAT-002", "title": "Approved Medical Supplier & Recall Verification Directory", "category": "equipment_catalog", "department": "Materials Management", "version": "v2.3", "owner": "Supply Chain Governance", "review_date": "2026-10-22", "classification": "INTERNAL_OPERATIONAL", "allowed_roles": ["INVENTORY_MANAGER", "HOSPITAL_ADMIN", "PHARMACIST", "SURGEON", "ADMIN"], "sections": ["1. Approved Vendors", "2. Emergency Backorder Procedure", "3. Lot Recall Workflow"], "content": "Approved synthetic vendors: SUP-MEDTECH-01 (Surgical/ICU Capital), SUP-STERILE-09 (Sterile OR Consumables), SUP-PHARMA-12 (Central Pharmacy), SUP-DIAGLAB-07 (Lab Reagents), SUP-IMAGING-03 (Radiology Probes)."},
        {"doc_id": "DOC-INF-001", "title": "Hospital Infection Prevention & Sterile Processing Policy", "category": "department_policy", "department": "General Medicine", "version": "v3.5", "owner": "Infection Control Committee", "review_date": "2026-10-08", "classification": "INTERNAL_OPERATIONAL", "allowed_roles": ALL_STAFF_ROLES, "sections": ["1. Isolation Precautions", "2. Autoclave Verification", "3. PPE Stock Escalation"], "content": "Central Sterile Processing verifies biological indicators on every autoclave cycle. Isolation PPE packs (INV-NURS-202) trigger automatic reorder review below 100 units."},
        {"doc_id": "DOC-SEC-001", "title": "Healthcare SOC Incident Response & Hindsight Memory Playbook", "category": "security_policy", "department": "Security", "version": "v1.4", "owner": "Hospital CISO Office", "review_date": "2026-11-10", "classification": "SECURITY_RESTRICTED", "allowed_roles": ["ADMIN", "HOSPITAL_ADMIN"], "sections": ["1. Advisory AI Boundaries", "2. Non-Whitelisting Rule", "3. Human-Approved Session Revocation"], "content": "ThreatMind Health investigations are strictly advisory. Prior FALSE_POSITIVE verdicts provide historical context but never automatically whitelist future alerts. Session revocation requires explicit Security Admin request, approval, execution, and audit verification."},
    ]

    inventory = [
        # Surgery (8 items)
        {"item_id": "INV-SURG-101", "item_name": "Laparoscopic Tower Set (Synthetic)", "category": "Surgical Equipment", "department": "Surgery", "storage_location": "OR-Core Bay 2", "quantity_available": 4, "reorder_threshold": 2, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-SURG-102", "item_name": "Sterile Trocar Procedure Kit", "category": "Surgical Consumable", "department": "Surgery", "storage_location": "Sterile Core Rack A4", "quantity_available": 18, "reorder_threshold": 10, "supplier_ref": "SUP-STERILE-09", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-SURG-103", "item_name": "Electrosurgical Grounding Pads", "category": "Surgical Consumable", "department": "Surgery", "storage_location": "Sterile Core Rack B1", "quantity_available": 6, "reorder_threshold": 15, "supplier_ref": "SUP-STERILE-09", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-SURG-104", "item_name": "Arthroscopy Irrigation Pump", "category": "Surgical Equipment", "department": "Surgery", "storage_location": "OR-Core Bay 4", "quantity_available": 3, "reorder_threshold": 1, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "CALIBRATED"},
        {"item_id": "INV-SURG-105", "item_name": "Sterile Orthopedic Drape Pack", "category": "Surgical Consumable", "department": "Surgery", "storage_location": "Sterile Core Rack A2", "quantity_available": 24, "reorder_threshold": 12, "supplier_ref": "SUP-STERILE-09", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-SURG-106", "item_name": "Laparoscopic Stapler Cartridge 45mm", "category": "Surgical Consumable", "department": "Surgery", "storage_location": "Sterile Core Vault C1", "quantity_available": 8, "reorder_threshold": 12, "supplier_ref": "SUP-STERILE-09", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-SURG-107", "item_name": "Absorbable Suture Pack 3-0", "category": "Surgical Consumable", "department": "Surgery", "storage_location": "Sterile Core Rack A1", "quantity_available": 140, "reorder_threshold": 40, "supplier_ref": "SUP-STERILE-09", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-SURG-108", "item_name": "OR Anesthesia Gas Monitor", "category": "Surgical Equipment", "department": "Surgery", "storage_location": "OR Theatre 3", "quantity_available": 5, "reorder_threshold": 2, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "MAINTENANCE_DUE"},
        # Nursing & General Medicine (6 items)
        {"item_id": "INV-NURS-201", "item_name": "IV Infusion Tubing Set (Synthetic)", "category": "Nursing Supply", "department": "Radiology", "storage_location": "Ward B Supply Room Shelf 3", "quantity_available": 85, "reorder_threshold": 30, "supplier_ref": "SUP-CAREFLOW-04", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-NURS-202", "item_name": "Isolation PPE Kit (Gown/Gloves/Mask)", "category": "Infection Control", "department": "General Medicine", "storage_location": "Central Supply Bay 1", "quantity_available": 72, "reorder_threshold": 100, "supplier_ref": "SUP-CAREFLOW-04", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-NURS-203", "item_name": "Bedside Fall-Alert Sensor Pad", "category": "Nursing Equipment", "department": "General Medicine", "storage_location": "Ward A Equipment Alcove", "quantity_available": 22, "reorder_threshold": 10, "supplier_ref": "SUP-CAREFLOW-04", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-NURS-204", "item_name": "Smart Infusion Pump Channel", "category": "Nursing Equipment", "department": "General Medicine", "storage_location": "Biomed Staging Room 2", "quantity_available": 34, "reorder_threshold": 15, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "CALIBRATED"},
        {"item_id": "INV-NURS-205", "item_name": "Sterile Wound Dressing Kit", "category": "Nursing Supply", "department": "General Medicine", "storage_location": "Ward A Supply Shelf 2", "quantity_available": 110, "reorder_threshold": 40, "supplier_ref": "SUP-CAREFLOW-04", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-NURS-206", "item_name": "Pulse Oximetry Disposable Sensor", "category": "Nursing Supply", "department": "General Medicine", "storage_location": "Ward B Supply Room Shelf 1", "quantity_available": 190, "reorder_threshold": 60, "supplier_ref": "SUP-CAREFLOW-04", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        # Pharmacy (8 items)
        {"item_id": "INV-PHARM-301", "item_name": "Synthetic Vitamin D3 1000 IU Packs", "category": "Pharmacy Stock", "department": "Pharmacy", "storage_location": "Central Pharmacy Vault A", "quantity_available": 240, "reorder_threshold": 50, "supplier_ref": "SUP-PHARMA-12", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-PHARM-302", "item_name": "Synthetic Omeprazole 20 mg Blisters", "category": "Pharmacy Stock", "department": "Pharmacy", "storage_location": "Central Pharmacy Vault A", "quantity_available": 12, "reorder_threshold": 40, "supplier_ref": "SUP-PHARMA-12", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-PHARM-303", "item_name": "Synthetic Metformin 500 mg Packs", "category": "Pharmacy Stock", "department": "Pharmacy", "storage_location": "Central Pharmacy Vault B", "quantity_available": 310, "reorder_threshold": 80, "supplier_ref": "SUP-PHARMA-12", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-PHARM-304", "item_name": "Synthetic Normal Saline 0.9% 1L Bags", "category": "Pharmacy IV Fluid", "department": "Pharmacy", "storage_location": "IV Fluid Bulk Room", "quantity_available": 420, "reorder_threshold": 150, "supplier_ref": "SUP-PHARMA-12", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-PHARM-305", "item_name": "Cold-Chain Biologic Storage Monitor", "category": "Pharmacy Equipment", "department": "Pharmacy", "storage_location": "Pharmacy Cold Vault 1", "quantity_available": 6, "reorder_threshold": 2, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "CALIBRATED"},
        {"item_id": "INV-PHARM-306", "item_name": "Synthetic Atorvastatin 20 mg Blisters", "category": "Pharmacy Stock", "department": "Pharmacy", "storage_location": "Central Pharmacy Vault B", "quantity_available": 185, "reorder_threshold": 60, "supplier_ref": "SUP-PHARMA-12", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-PHARM-307", "item_name": "Synthetic Amoxicillin 500 mg Capsules", "category": "Pharmacy Stock", "department": "Pharmacy", "storage_location": "Central Pharmacy Vault A", "quantity_available": 28, "reorder_threshold": 50, "supplier_ref": "SUP-PHARMA-12", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-PHARM-308", "item_name": "Automated Dispensing Cabinet Cassette", "category": "Pharmacy Equipment", "department": "Pharmacy", "storage_location": "Pharmacy Core Bay 3", "quantity_available": 14, "reorder_threshold": 5, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        # Laboratory (5 items)
        {"item_id": "INV-LAB-401", "item_name": "Hematology Analyzer Reagent Pack", "category": "Laboratory Reagent", "department": "Laboratory", "storage_location": "Lab Cold Room C2", "quantity_available": 9, "reorder_threshold": 12, "supplier_ref": "SUP-DIAGLAB-07", "approval_status": "APPROVED", "maintenance_status": "CALIBRATED"},
        {"item_id": "INV-LAB-402", "item_name": "Coagulation Assay Cuvette Box", "category": "Laboratory Reagent", "department": "Laboratory", "storage_location": "Lab Cold Room C1", "quantity_available": 32, "reorder_threshold": 15, "supplier_ref": "SUP-DIAGLAB-07", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-LAB-403", "item_name": "Clinical Chemistry Calibration Control", "category": "Laboratory Reagent", "department": "Laboratory", "storage_location": "Lab Freezer F1", "quantity_available": 18, "reorder_threshold": 10, "supplier_ref": "SUP-DIAGLAB-07", "approval_status": "APPROVED", "maintenance_status": "CALIBRATED"},
        {"item_id": "INV-LAB-404", "item_name": "Vacuum Specimen Collection Tubes (100ct)", "category": "Laboratory Consumable", "department": "Laboratory", "storage_location": "Phlebotomy Depot 1", "quantity_available": 95, "reorder_threshold": 30, "supplier_ref": "SUP-DIAGLAB-07", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-LAB-405", "item_name": "High-Speed Benchtop Centrifuge", "category": "Laboratory Equipment", "department": "Laboratory", "storage_location": "Core Lab Bench 4", "quantity_available": 4, "reorder_threshold": 2, "supplier_ref": "SUP-DIAGLAB-07", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        # Radiology (4 items)
        {"item_id": "INV-RAD-501", "item_name": "Portable Ultrasound Probe Unit", "category": "Imaging Equipment", "department": "Radiology", "storage_location": "Radiology Bay 1", "quantity_available": 3, "reorder_threshold": 1, "supplier_ref": "SUP-IMAGING-03", "approval_status": "APPROVED", "maintenance_status": "MAINTENANCE_DUE"},
        {"item_id": "INV-RAD-502", "item_name": "CT Contrast Power Injector Tubing", "category": "Imaging Consumable", "department": "Radiology", "storage_location": "CT Suite Storage 2", "quantity_available": 46, "reorder_threshold": 20, "supplier_ref": "SUP-IMAGING-03", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-RAD-503", "item_name": "MRI Cryogen Pressure Sensor", "category": "Imaging Equipment", "department": "Radiology", "storage_location": "MRI Suite Technical Room", "quantity_available": 2, "reorder_threshold": 1, "supplier_ref": "SUP-IMAGING-03", "approval_status": "APPROVED", "maintenance_status": "CALIBRATED"},
        {"item_id": "INV-RAD-504", "item_name": "Lead Protective Apron Set", "category": "Imaging Safety", "department": "Radiology", "storage_location": "Fluoroscopy Rack 1", "quantity_available": 14, "reorder_threshold": 6, "supplier_ref": "SUP-IMAGING-03", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        # Cardiology, Oncology, ICU, ER, Neurology, Pediatrics (11 items)
        {"item_id": "INV-CARD-601", "item_name": "Radial Arterial Access Kit (Synthetic)", "category": "Cardiology Consumable", "department": "Cardiology", "storage_location": "Cath Lab Bay 1", "quantity_available": 26, "reorder_threshold": 12, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-CARD-602", "item_name": "Contrast Injector Syringe Pack", "category": "Cardiology Consumable", "department": "Cardiology", "storage_location": "Cath Lab Bay 2", "quantity_available": 10, "reorder_threshold": 15, "supplier_ref": "SUP-IMAGING-03", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-CARD-603", "item_name": "12-Lead Telemetry Transmitter", "category": "Cardiology Equipment", "department": "Cardiology", "storage_location": "Cardiology Telemetry Desk", "quantity_available": 16, "reorder_threshold": 6, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "CALIBRATED"},
        {"item_id": "INV-ONC-701", "item_name": "Closed-System Infusion Transfer Device", "category": "Oncology Consumable", "department": "Oncology", "storage_location": "Oncology Infusion Bay 1", "quantity_available": 44, "reorder_threshold": 20, "supplier_ref": "SUP-PHARMA-12", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-ONC-702", "item_name": "Hazardous Drug Spill Containment Kit", "category": "Oncology Safety", "department": "Oncology", "storage_location": "Oncology Infusion Bay 1", "quantity_available": 7, "reorder_threshold": 5, "supplier_ref": "SUP-CAREFLOW-04", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-ICU-801", "item_name": "Sterile Central Line Dressing Kit", "category": "ICU Consumable", "department": "Intensive Care", "storage_location": "ICU Core Supply Closet", "quantity_available": 54, "reorder_threshold": 25, "supplier_ref": "SUP-STERILE-09", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-ICU-802", "item_name": "Arterial Pressure Transducer Set", "category": "ICU Consumable", "department": "Intensive Care", "storage_location": "ICU Core Supply Closet", "quantity_available": 19, "reorder_threshold": 20, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-ICU-803", "item_name": "Critical Care Mechanical Ventilator", "category": "ICU Equipment", "department": "Intensive Care", "storage_location": "ICU Equipment Bay 3", "quantity_available": 8, "reorder_threshold": 3, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "CALIBRATED"},
        {"item_id": "INV-ER-901", "item_name": "Rapid Fluid Infuser Cassette", "category": "Emergency Consumable", "department": "Emergency", "storage_location": "Trauma Bay 1 Cabinet", "quantity_available": 15, "reorder_threshold": 10, "supplier_ref": "SUP-CAREFLOW-04", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-ER-902", "item_name": "Emergency Airway Intubation Kit", "category": "Emergency Equipment", "department": "Emergency", "storage_location": "Trauma Bay 1 Crash Cart", "quantity_available": 9, "reorder_threshold": 5, "supplier_ref": "SUP-MEDTECH-01", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
        {"item_id": "INV-PEDS-950", "item_name": "Pediatric Micro-Drip IV Administration Set", "category": "Pediatrics Consumable", "department": "Pediatrics", "storage_location": "Pediatrics Ward Supply 2", "quantity_available": 64, "reorder_threshold": 25, "supplier_ref": "SUP-CAREFLOW-04", "approval_status": "APPROVED", "maintenance_status": "OPERATIONAL"},
    ]

    # Deterministically expand authoritative synthetic inventory to 252 items across all clinical departments
    # (~15% intentionally below reorder threshold, ~10% MAINTENANCE_DUE for operational alerts).
    dept_specs = [
        ("SURG", "Surgery", "Surgical Consumable", "Sterile Core Rack", "SUP-STERILE-09", [
            "Sterile Scalpel Blade Pack", "Laparoscopic Insufflation Tubing", "Hemostatic Clip Applier",
            "Surgical Suction Canister", "Sterile Gown XL Pack", "Bipolar Forceps Tip",
            "Endoscopic Specimen Bag", "Wound Protector Ring", "Surgical Skin Stapler",
            "Arthroscopic Shaver Blade", "Sterile Bone Wax Pack", "Vascular Vessel Loop",
            "OR Table Positioning Pad", "Sterile Irrigation Bulb", "Synthetic Mesh Patch",
            "Electrocautery Pencil", "Surgical Light Handle Cover", "Sterile Mayo Stand Cover",
            "Abdominal Retractor Blade", "Microvascular Clamp Set", "Operating Microscope Drape",
        ]),
        ("NURS", "General Medicine", "Nursing Supply", "Ward Supply Bay", "SUP-CAREFLOW-04", [
            "Non-Sterile Nitrile Gloves (100ct)", "Alcohol Prep Swab Box", "Peripheral IV Catheter 20G",
            "Transparent Film Dressing", "Chlorhexidine Skin Swab", "Disposable Blood Pressure Cuff",
            "Thermometer Probe Covers", "Saline Flush Syringe 10mL", "Enteral Feeding Tube Kit",
            "Urinary Catheterization Tray", "Pressure Relief Heel Boot", "Patient Transfer Slide Sheet",
            "Oxygen Nasal Cannula", "Nebulizer Mask Kit", "Suction Catheter 14Fr",
            "Specimen Biohazard Bag", "Telemetry Lead Wire Set", "Bedside Sharps Container",
            "Sterile Gauze Sponge 4x4", "Elastic Compression Bandage", "Hypoallergenic Medical Tape",
        ]),
        ("PHARM", "Pharmacy", "Pharmacy Stock", "Central Pharmacy Vault", "SUP-PHARMA-12", [
            "Synthetic Lisinopril 10 mg Pack", "Synthetic Losartan 50 mg Pack", "Synthetic Amlodipine 5 mg Pack",
            "Synthetic Acetaminophen 500 mg Pack", "Synthetic Ibuprofen 400 mg Pack", "Synthetic Pantoprazole 40 mg Vial",
            "Synthetic Ceftriaxone 1 g Vial", "Synthetic Azithromycin 250 mg Pack", "Synthetic Insulin Glargine Pen",
            "Synthetic Heparin Flush Vial", "Synthetic Enoxaparin 40 mg Syringe", "Synthetic Ondansetron 4 mg Vial",
            "Synthetic Furosemide 20 mg Pack", "Synthetic Levothyroxine 50 mcg Pack", "Synthetic Albuterol Inhaler",
            "Synthetic Lactated Ringers 1L Bag", "Synthetic Dextrose 5% 500mL Bag", "Synthetic Potassium Chloride Vial",
            "Synthetic Magnesium Sulfate Vial", "Synthetic Hydrocortisone 100 mg Vial", "Synthetic Vancomycin 1 g Vial",
        ]),
        ("LAB", "Laboratory", "Laboratory Reagent", "Lab Cold Room", "SUP-DIAGLAB-07", [
            "Basic Metabolic Panel Cartridge", "Liver Function Enzyme Reagent", "Troponin-I Assay Cassette",
            "HbA1c Immunoassay Kit", "Urinalysis Dipstick Vial", "Blood Culture Aerobic Bottle",
            "Blood Culture Anaerobic Bottle", "PCR Extraction Buffer Pack", "Gram Stain Reagent Set",
            "Microscope Slide Box (100ct)", "Pipette Filter Tips 200uL", "Electrolyte ISE Electrode",
            "Lipid Panel Calibration Kit", "Thyroid TSH Assay Pack", "D-Dimer Quantitative Kit",
            "Serum Separator Tubes (100ct)", "EDTA Lavender Tubes (100ct)", "Sodium Citrate Blue Tubes",
            "Cryogenic Sample Storage Box", "Biosafety Cabinet HEPA Filter", "Automated Stainer Cartridge",
        ]),
        ("RAD", "Radiology", "Imaging Consumable", "Radiology Supply Suite", "SUP-IMAGING-03", [
            "Ultrasound Acoustic Gel Bottle", "Sterile Ultrasound Probe Cover", "Gadolinium MRI Contrast Vial",
            "Iodinated CT Contrast Bottle", "X-Ray Detector Protective Sleeve", "Mammography Compression Paddle",
            "Interventional Biopsy Needle 18G", "Fluoroscopy C-Arm Drape", "MRI-Safe Earplug Dispenser",
            "Radiation Dosimeter Badge Pack", "CT Injector Syringe 200mL", "Lead Thyroid Shield Collar",
            "Portable X-Ray Grid Cassette", "Ultrasound Thermal Printer Roll", "PACS Diagnostic Monitor Calibrator",
            "Angiography Guidewire 0.035in", "CT Table Cushion Pad", "MRI Knee Coil Cushion",
            "Vascular Sheath Introducer 6Fr", "Contrast Warmer Cassette", "Radiology Positioning Sponge Set",
        ]),
        ("CARD", "Cardiology", "Cardiology Consumable", "Cath Lab Bay", "SUP-MEDTECH-01", [
            "Diagnostic Angiography Catheter", "Coronary Inflation Device", "ECG Disposable Electrode Pack",
            "Defibrillator Multifunction Pads", "Holter Monitor Patch Kit", "Radial Compression Wristband",
            "Temporary Pacing Lead", "Cardiac Output Sensor Cable", "Echocardiography Probe Cover",
            "Stress Test Lead Harness", "Pressure Manifold 3-Port", "Introducer Dilator Set",
            "Hemodynamic Monitoring Tubing", "Balloon Inflation Syringe", "Coronary Guide Catheter",
            "Cardiac Telemetry Battery Pack", "Cath Lab Sterile Table Drape", "Arterial Closure Device",
            "Electrophysiology Patch Set", "Pericardiocentesis Tray", "Portable ECG Paper Roll",
        ]),
        ("ONC", "Oncology", "Oncology Consumable", "Oncology Infusion Bay", "SUP-PHARMA-12", [
            "Implanted Port Huber Needle 20G", "Chemo-Rated Nitrile Gloves", "Closed-System Vial Adapter",
            "Chemotherapy IV Tubing Set", "Hazardous Waste Sharps Bin", "Cold Cap Scalp Cooling Liner",
            "Bone Marrow Biopsy Tray", "Infusion Chair IV Pole Clamp", "Filter Needle 5-Micron",
            "Extravasation Antidote Kit", "Oncology Gown Impervious Pack", "Central Line Heparin Lock Kit",
            "Cytotoxic Surface Wipe Pack", "Ambulatory Infusion Pump Bag", "Subcutaneous Infusion Set",
            "Antiemetic Pre-Med Supply Pack", "Apheresis Collection Tubing", "Stem Cell Cryo Storage Bag",
            "Oncology Lab Draw Transfer Kit", "Chemotherapy Spill Absorbent Pad", "Oral Oncology Handling Tray",
        ]),
        ("ICU", "Intensive Care", "ICU Consumable", "ICU Core Supply", "SUP-MEDTECH-01", [
            "Ventilator Heated Wire Circuit", "Endotracheal Tube 7.5mm", "Closed Inline Suction System",
            "Triple-Lumen Central Line Kit", "Arterial Line Radial Kit", "Continuous Renal Dialysis Filter",
            "End-Tidal CO2 Sampling Line", "High-Flow Nasal Cannula Circuit", "Esophageal Temperature Probe",
            "ICU Bedside Monitor ECG Cable", "Non-Invasive BiPAP Full Mask", "Tracheostomy Care Kit",
            "Chest Tube Drainage System", "Bronchoscopy Adapter Swivel", "Hemodialysis Catheter Kit",
            "ICP Monitoring Transducer", "Vasoactive Drug Smart Tubing", "Oral Care Suction Swab Kit",
            "Bair Hugger Warming Blanket", "ABG Heparinized Syringe Pack", "ICU Delirium Sleep Mask Kit",
        ]),
        ("ER", "Emergency", "Emergency Supply", "Trauma Bay Cabinet", "SUP-CAREFLOW-04", [
            "Cervical Spine Immobilizer Collar", "Intraosseous Vascular Access Kit", "Tourniquet Combat Application",
            "Pelvic Binder Stabilization Belt", "Suture Laceration Repair Tray", "Burn Sterile Dressing Sheet",
            "Bag-Valve-Mask Resuscitator", "Video Laryngoscope Blade #3", "Chest Decompression Needle 14G",
            "Splint Moldable Aluminum Roll", "Emergency Cricothyrotomy Kit", "Nasal Packing Tamponade Kit",
            "Gastric Lavage Tube 18Fr", "Ocular Irrigation Morgan Lens", "Trauma Shears Heavy Duty",
            "Rapid Blood Warmer Tubing", "Portable Suction Canister Kit", "Pediatric Broselow Tape Kit",
            "Anaphylaxis Autoinjector Trainer", "Point-of-Care Glucose Strips", "Fracture Traction Splint",
        ]),
        ("PEDS", "Pediatrics", "Pediatrics Supply", "Pediatrics Ward Supply", "SUP-CAREFLOW-04", [
            "Pediatric Oxygen Mask Small", "Neonatal Heel Lancet Pack", "Pediatric Blood Pressure Cuff S",
            "Oral Medication Dosing Syringe", "Pediatric IV Stabilization Board", "Infant Phototherapy Eye Shield",
            "Pediatric Pulse Ox Wrap Sensor", "Neonatal Umbilical Catheter Kit", "Pediatric Nebulizer Duck Mask",
            "Infant Digital Scale Liner", "Pediatric Lumbar Puncture Tray", "Pediatric Nasal Aspirator Bulb",
            "Neonatal Incubator Humidity Filter", "Pediatric Enteral Extension Set", "Child-Safe Thermometry Probe",
            "Pediatric Cast Padding Roll", "Infant Suction Trap 40mL", "Pediatric Vein Finder Sleeve",
            "Neonatal CPAP Nasal Prongs", "Pediatric Crutch Pair Adjustable", "Pediatric Comfort Care Kit",
        ]),
    ]

    for code, dept, cat, loc_prefix, supplier, names in dept_specs:
        for idx, item_name in enumerate(names, start=1):
            item_num = 1000 + idx
            # Deterministic threshold/quantity mix: ~15% low stock, ~10% maintenance_due
            threshold = 10 + (idx % 5) * 5
            is_low = (idx % 7 == 0)
            qty = max(1, threshold - 3) if is_low else threshold + 15 + (idx * 3)
            maint = "MAINTENANCE_DUE" if (idx % 10 == 0) else ("CALIBRATED" if idx % 4 == 0 else "OPERATIONAL")
            inventory.append({
                "item_id": f"INV-{code}-{item_num}",
                "item_name": f"{item_name} (Synthetic)",
                "category": cat,
                "department": dept,
                "storage_location": f"{loc_prefix} {(idx % 4) + 1}",
                "quantity_available": qty,
                "reorder_threshold": threshold,
                "supplier_ref": supplier,
                "approval_status": "APPROVED",
                "maintenance_status": maint,
            })

    return {
        "schema_version": "2.1",
        "synthetic_only": True,
        "departments": departments,
        "integrations": integrations,
        "guidelines": guidelines,
        "documents": documents,
        "inventory": inventory,
    }


def load_or_create_catalog(path: Path = CATALOG_PATH) -> dict[str, Any]:
    """Load `data/hospital_catalog.json`, creating it deterministically if missing."""
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    catalog = build_default_catalog()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
    return catalog


if __name__ == "__main__":
    cat = build_default_catalog()
    CATALOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CATALOG_PATH.write_text(json.dumps(cat, indent=2) + "\n", encoding="utf-8")
    print(
        f"Wrote {CATALOG_PATH}: {len(cat['departments'])} depts, {len(cat['documents'])} docs, "
        f"{len(cat['inventory'])} inventory items, {len(cat['guidelines'])} guidelines, "
        f"{len(cat['integrations'])} integrations."
    )
