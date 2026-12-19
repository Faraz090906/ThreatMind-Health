"""Composition and reproducible synthetic fixture setup for the hospital backend."""
from __future__ import annotations

import random
from datetime import timedelta
from pathlib import Path
from typing import Any

from hospital_app.backend.hospital_service import HospitalService
from backend.schemas import utc_now
from backend.service import ThreatMindService
from backend.storage import DEFAULT_DB_PATH


# Deterministic pools of fictional synthetic identifiers used when generating extra cohort patients.
_FIRST_NAMES = ("Aarav", "Meera", "Rohan", "Kavya", "Vikram", "Ananya", "Dev", "Priya", "Nikhil", "Tara")
_LAST_NAMES = ("Sharma", "Nair", "Reddy", "Iyer", "Patel", "Menon", "Verma", "Kapoor", "Rao", "Desai")
_DEPARTMENTS = ("General Medicine", "Radiology", "Oncology", "Surgery", "Emergency")
_COMPLAINTS = (
    "Routine follow-up review",
    "Mild fatigue and lab check",
    "Scheduled imaging check-in",
    "Post-visit medication review",
)
_MEDS = (
    ("Synthetic Vitamin D3", "1000 IU", "Once daily"),
    ("Synthetic Iron Supplement", "65 mg", "Once daily"),
    ("Synthetic Omeprazole", "20 mg", "Before breakfast"),
    ("Synthetic Cetirizine", "10 mg", "At bedtime"),
)


def create_hospital_backend(
    db_path: str | Path = DEFAULT_DB_PATH,
    *,
    soc: ThreatMindService | None = None,
) -> HospitalService:
    """Use environment-configured Groq/Hindsight through the shared SOC service."""
    from dotenv import load_dotenv

    # Load local ignored .env (if present) without hardcoding or exposing any credentials.
    load_dotenv()
    owns_soc = soc is None
    # Share one SQLite database path between HospitalService and ThreatMindService so SOC UI sees live events.
    active_soc = soc if soc is not None else ThreatMindService(db_path=str(db_path))
    try:
        return HospitalService(db_path, soc=active_soc, owns_soc=owns_soc)
    except Exception:
        if owns_soc:
            active_soc.close()
        raise


def seed_hospital_demo(
    hospital: HospitalService,
    password: str,
    *,
    seed: int = 42,
    extra_patients: int = 0,
    include_all_roles: bool = False,
) -> dict[str, Any]:
    """One-time reproducible synthetic setup. Caller supplies a local demo password."""
    # Fixed-seed RNG ensures reproducible synthetic cohort generation across machines.
    rng = random.Random(seed)
    now = utc_now()

    # Step 1: Bootstrap the single initial security administrator (refuses if any admin already exists).
    admin_id = hospital.bootstrap_admin("security.demo", password)
    admin = hospital.login("security.demo", password)["token"]
    try:
        # Step 2: Register the two core synthetic patients (each gets its own isolated record).
        patient_account = hospital.register_patient(
            "patient.demo",
            password,
            full_name="Aarav Sharma (Synthetic)",
            dob="1986-05-14",
            department="Radiology",
        )
        second_account = hospital.register_patient(
            "patient.other",
            password,
            full_name="Meera Nair (Synthetic)",
            dob="1991-09-22",
            department="Oncology",
        )

        # Step 3: Provision and approve core institutional staff accounts.
        doctor_id = hospital.create_staff(admin, "doctor.demo", password, "DOCTOR", "Radiology")
        hospital.approve_staff(admin, doctor_id)
        nurse_id = hospital.create_staff(admin, "nurse.demo", password, "NURSE", "Radiology")
        hospital.approve_staff(admin, nurse_id)
        staff_id = hospital.create_staff(admin, "staff.demo", password, "STAFF", "General Medicine")
        hospital.approve_staff(admin, staff_id)

        # Optional full 11-role hospital roster (Surgeon, Pharmacist, Lab Staff, Radiologist,
        # Receptionist, Inventory Manager, Hospital Admin).
        extra_role_ids: dict[str, str] = {}
        if include_all_roles:
            role_specs = [
                ("surgeon_id", "surgeon.demo", "SURGEON", "Surgery"),
                ("pharmacist_id", "pharmacist.demo", "PHARMACIST", "Pharmacy"),
                ("lab_staff_id", "lab.demo", "LAB_STAFF", "Laboratory"),
                ("radiologist_id", "radiologist.demo", "RADIOLOGIST", "Radiology"),
                ("receptionist_id", "receptionist.demo", "RECEPTIONIST", "Front Desk"),
                ("inventory_manager_id", "inventory.demo", "INVENTORY_MANAGER", "Materials Management"),
                ("hospital_admin_id", "hospital.admin", "HOSPITAL_ADMIN", "Hospital Administration"),
            ]
            for key, uname, role, dept in role_specs:
                aid = hospital.create_staff(admin, uname, password, role, dept)
                hospital.approve_staff(admin, aid)
                extra_role_ids[key] = aid
            # Leave one pending staff account so Hospital Admin operational view shows real pending approvals.
            extra_role_ids["pending_staff_id"] = hospital.create_staff(
                admin, "pending.nurse", password, "NURSE", "Emergency"
            )

        # Step 4: Populate relational clinical records (appointments, consultations, labs, imaging, prescriptions, tasks).
        patient = hospital.login("patient.demo", password)
        other = hospital.login("patient.other", password)
        try:
            hospital.set_synthetic_record(
                admin,
                patient["patient_id"],
                {
                    "assessments": [{"title": "Synthetic follow-up", "status": "Recorded"}],
                    "appointments": [{"type": "Routine review", "status": "Scheduled"}],
                    "prescriptions": [],
                },
            )
            hospital.add_relational_clinical_items(
                admin,
                patient["patient_id"],
                appointments=[
                    {
                        "id": "APPT-SYN-1001",
                        "doctor_id": doctor_id,
                        "department": "Radiology",
                        "appointment_type": "Routine review",
                        "scheduled_at": (now + timedelta(days=5)).isoformat(),
                        "status": "Scheduled",
                        "notes": "Synthetic imaging follow-up appointment.",
                    }
                ],
                consultations=[
                    {
                        "id": "ENC-SYN-2001",
                        "author_id": doctor_id,
                        "author_role": "DOCTOR",
                        "department": "Radiology",
                        "chief_complaint": "Scheduled chest imaging review",
                        "clinical_notes": "Synthetic baseline imaging reviewed; no acute synthetic findings.",
                        "followup_instructions": "Continue current Vitamin D3 regimen and return in 5 days for follow-up.",
                        "released": 1,
                        "created_at": (now - timedelta(days=7)).isoformat(),
                    },
                    {
                        "id": "ENC-SYN-2002",
                        "author_id": doctor_id,
                        "author_role": "DOCTOR",
                        "department": "Surgery",
                        "chief_complaint": "Pre-operative surgical readiness note (unreleased draft)",
                        "clinical_notes": "Preliminary internal surgical planning note awaiting attending sign-off.",
                        "followup_instructions": "Pending clinician release.",
                        "released": 0,
                        "created_at": (now - timedelta(days=1)).isoformat(),
                    },
                ],
                reports=[
                    {
                        "id": "REP-SYN-3001",
                        "category": "Imaging",
                        "title": "Synthetic Baseline Radiology Summary",
                        "summary": "Synthetic imaging metadata archived to internal PACS. Within normal limits.",
                        "status": "Final",
                        "authored_by": doctor_id,
                        "released": 1,
                        "created_at": (now - timedelta(days=7)).isoformat(),
                    }
                ],
                prescriptions=[
                    {
                        "id": "RX-SYN-4001",
                        "prescriber_id": doctor_id,
                        "medication": "Synthetic Vitamin D3",
                        "dosage": "1000 IU",
                        "frequency": "Once daily",
                        "status": "Active",
                        "review_status": "Pharmacist Verified",
                        "created_at": (now - timedelta(days=7)).isoformat(),
                    }
                ],
                lab_orders=[
                    {
                        "id": "LAB-SYN-5001",
                        "ordered_by": doctor_id,
                        "test_name": "Synthetic Complete Blood Count (CBC)",
                        "specimen_status": "VERIFIED",
                        "result_summary": "Hemoglobin and WBC within synthetic reference interval.",
                        "released": 1,
                        "department": "Laboratory",
                        "created_at": (now - timedelta(days=4)).isoformat(),
                    },
                    {
                        "id": "LAB-SYN-5002",
                        "ordered_by": doctor_id,
                        "test_name": "Synthetic Pre-Op Coagulation Panel",
                        "specimen_status": "IN_ANALYSIS",
                        "result_summary": "Preliminary assay in progress.",
                        "released": 0,
                        "department": "Laboratory",
                        "created_at": (now - timedelta(hours=6)).isoformat(),
                    },
                ],
                imaging_reports=[
                    {
                        "id": "IMG-SYN-6001",
                        "modality": "Ultrasound",
                        "title": "Synthetic Abdominal Ultrasound",
                        "findings_summary": "Routine synthetic scan completed; archived to internal PACS.",
                        "pacs_ref": "pacs.hospital.internal/study/SYN-6001",
                        "released": 1,
                        "authored_by": doctor_id,
                        "created_at": (now - timedelta(days=6)).isoformat(),
                    }
                ],
                care_tasks=[
                    {
                        "id": "TASK-SYN-7001",
                        "assigned_to": nurse_id,
                        "task_type": "Shift Handover",
                        "description": "Confirm baseline vitals and pre-visit questionnaire before follow-up.",
                        "status": "PENDING",
                        "handover_note": "Patient stable; awaiting scheduled Radiology review.",
                        "due_at": (now + timedelta(hours=4)).isoformat(),
                    }
                ],
            )
            hospital.add_relational_clinical_items(
                admin,
                other["patient_id"],
                appointments=[
                    {
                        "id": "APPT-SYN-1002",
                        "department": "Oncology",
                        "appointment_type": "Synthetic lab check",
                        "scheduled_at": (now + timedelta(days=10)).isoformat(),
                        "status": "Scheduled",
                        "notes": "Synthetic oncology clinic review.",
                    }
                ],
                reports=[
                    {
                        "id": "REP-SYN-3002",
                        "category": "Lab",
                        "title": "Synthetic Metabolic Panel",
                        "summary": "Synthetic lab markers within expected reference intervals.",
                        "status": "Final",
                        "released": 1,
                        "created_at": (now - timedelta(days=3)).isoformat(),
                    }
                ],
            )

            # Step 5: Assign authorized care team ONLY to patient.demo (patient.other stays unassigned
            # so authorization denials and cross-patient BOLA attempts can be demonstrated cleanly).
            hospital.assign_patient(admin, doctor_id, patient["patient_id"])
            hospital.assign_patient(admin, nurse_id, patient["patient_id"])
            for role_key in ("surgeon_id", "pharmacist_id", "lab_staff_id", "radiologist_id"):
                if role_key in extra_role_ids:
                    hospital.assign_patient(admin, extra_role_ids[role_key], patient["patient_id"])

            # Step 6: Optionally generate a larger reproducible synthetic cohort for scale demos.
            extra_patient_ids: list[str] = []
            for idx in range(max(0, int(extra_patients))):
                fname = rng.choice(_FIRST_NAMES)
                lname = rng.choice(_LAST_NAMES)
                dept = rng.choice(_DEPARTMENTS)
                uname = f"patient.syn{idx + 1:03d}"
                hospital.register_patient(
                    uname,
                    password,
                    full_name=f"{fname} {lname} (Synthetic #{idx + 1})",
                    dob=f"{rng.randint(1955, 2002)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
                    department=dept,
                )
                login_info = hospital.login(uname, password)
                pid = login_info["patient_id"]
                hospital.logout(login_info["token"])
                med = rng.choice(_MEDS)
                hospital.add_relational_clinical_items(
                    admin,
                    pid,
                    appointments=[
                        {
                            "doctor_id": doctor_id if idx % 2 == 0 else None,
                            "department": dept,
                            "appointment_type": "Synthetic clinic visit",
                            "scheduled_at": (now + timedelta(days=rng.randint(1, 30))).isoformat(),
                            "status": "Scheduled",
                        }
                    ],
                    consultations=[
                        {
                            "author_id": doctor_id,
                            "author_role": "DOCTOR",
                            "department": dept,
                            "chief_complaint": rng.choice(_COMPLAINTS),
                            "clinical_notes": "Synthetic reproducible cohort note.",
                            "followup_instructions": "Routine synthetic follow-up as scheduled.",
                            "created_at": (now - timedelta(days=rng.randint(1, 45))).isoformat(),
                        }
                    ],
                    prescriptions=[
                        {
                            "prescriber_id": doctor_id,
                            "medication": med[0],
                            "dosage": med[1],
                            "frequency": med[2],
                            "status": "Active",
                            "review_status": "Verified",
                        }
                    ],
                )
                if idx % 2 == 0:
                    hospital.assign_patient(admin, doctor_id, pid)
                if idx % 3 == 0:
                    hospital.assign_patient(admin, nurse_id, pid)
                extra_patient_ids.append(pid)

            return {
                "admin_id": admin_id,
                "patient_account": patient_account,
                "other_account": second_account,
                "doctor_id": doctor_id,
                "nurse_id": nurse_id,
                "staff_id": staff_id,
                "patient_id": patient["patient_id"],
                "other_patient_id": other["patient_id"],
                "extra_patient_ids": extra_patient_ids,
                "seed": seed,
                **extra_role_ids,
            }
        finally:
            hospital.logout(patient["token"])
            hospital.logout(other["token"])
    finally:
        hospital.logout(admin)
