"""Fast, deterministic enterprise synthetic hospital seeder (1,000+ patients, 200+ doctors, 1,050+ staff).

Appends cleanly on top of an existing database (preserving existing alerts, reports, verdicts,
and core demo accounts) or bootstraps a fresh database automatically.
Runs in < 5 seconds using batched SQLite WAL transactions and per-role scrypt hashing.

Usage (interactive password prompt — never hardcodes secrets):
  python -m scripts.seed_enterprise_hospital --db data/threatmind.db --seed 42

Optional non-interactive password via process environment variable:
  python -m scripts.seed_enterprise_hospital --db data/threatmind.db --password-env DEMO_SEED_PW
"""
from __future__ import annotations

import argparse
import json
import os
import random
import time
from datetime import timedelta
from getpass import getpass
from pathlib import Path
from typing import Any

from hospital_app.backend.hospital_runtime import create_hospital_backend, seed_hospital_demo
from hospital_app.backend.hospital_service import HospitalService, _password_hash
from backend.schemas import utc_now
from backend.storage import DEFAULT_DB_PATH


_FIRST = (
    "Aarav", "Meera", "Rohan", "Kavya", "Vikram", "Ananya", "Dev", "Priya", "Nikhil", "Tara",
    "Arjun", "Diya", "Siddharth", "Neha", "Aditya", "Pooja", "Karan", "Riya", "Varun", "Sneha",
    "Harsh", "Isha", "Pranav", "Nandini", "Rahul", "Shreya", "Manish", "Tanvi", "Vivek", "Aditi",
)
_LAST = (
    "Sharma", "Nair", "Reddy", "Iyer", "Patel", "Menon", "Verma", "Kapoor", "Rao", "Desai",
    "Kulkarni", "Joshi", "Bhat", "Gupta", "Mehta", "Bose", "Das", "Pillai", "Choudhary", "Singh",
)
_CLINICAL_DEPTS = (
    "General Medicine", "Radiology", "Surgery", "Cardiology",
    "Oncology", "Neurology", "Emergency", "Intensive Care", "Pediatrics",
)
_COMPLAINTS = (
    "Routine follow-up review", "Mild fatigue and lab review", "Scheduled diagnostic imaging check",
    "Post-visit medication reconciliation", "Hypertension blood pressure follow-up",
    "Pre-operative readiness assessment", "Post-discharge symptom check",
    "Annual preventive wellness evaluation", "Chronic care management review",
)
_FOLLOWUPS = (
    "Continue current synthetic regimen and schedule follow-up in 4 weeks.",
    "Complete pending routine blood panel prior to next outpatient review.",
    "Monitor symptoms and contact assigned department if discomfort worsens.",
    "Routine imaging reviewed; maintain normal activity and return in 3 months.",
)
_LAB_TESTS = (
    ("Synthetic Complete Blood Count (CBC)", "Hemoglobin, WBC, and platelets within synthetic reference range."),
    ("Synthetic Basic Metabolic Panel", "Electrolytes and renal creatinine markers within expected bounds."),
    ("Synthetic Lipid Profile", "Total cholesterol and LDL within synthetic baseline thresholds."),
    ("Synthetic Liver Function Panel", "AST/ALT/bilirubin within synthetic laboratory reference interval."),
    ("Synthetic HbA1c Assay", "Glycemic index stable compared to prior synthetic record."),
    ("Synthetic Coagulation Panel", "PT/INR within expected synthetic pre-procedure parameters."),
)
_IMAGING = (
    ("Ultrasound", "Synthetic Abdominal Ultrasound", "No acute synthetic findings; archived to internal PACS."),
    ("X-Ray", "Synthetic Chest Radiograph", "Clear lung fields on synthetic imaging study."),
    ("CT", "Synthetic Contrast CT Summary", "Routine synthetic follow-up CT; stable baseline anatomy."),
    ("MRI", "Synthetic Spine/Brain MRI", "Completed synthetic MRI sequence stored in internal PACS."),
)
_MEDS = (
    ("Synthetic Vitamin D3", "1000 IU", "Once daily"),
    ("Synthetic Omeprazole", "20 mg", "Before breakfast"),
    ("Synthetic Metformin", "500 mg", "Twice daily"),
    ("Synthetic Atorvastatin", "20 mg", "At bedtime"),
    ("Synthetic Lisinopril", "10 mg", "Once daily"),
    ("Synthetic Amlodipine", "5 mg", "Once daily"),
    ("Synthetic Levothyroxine", "50 mcg", "Every morning"),
    ("Synthetic Iron Supplement", "65 mg", "Once daily"),
)
_TASKS = (
    ("Shift Handover", "Verify vital trends and confirm scheduled diagnostic prep."),
    ("Medication Reconciliation", "Review active synthetic prescription list with assigned clinician."),
    ("Post-Visit Education", "Confirm patient received written follow-up instructions."),
    ("Specimen Intake Check", "Verify lab order specimen barcode before transport to Laboratory."),
)


def seed_enterprise_scale(
    hospital: HospitalService,
    password: str,
    *,
    seed: int = 42,
    target_patients: int = 1000,
    target_doctors: int = 150,
    target_surgeons: int = 50,
    target_nurses: int = 500,
    target_pharmacists: int = 80,
    target_lab_staff: int = 120,
    target_inventory_mgrs: int = 30,
    target_hosp_admins: int = 20,
    target_general_staff: int = 90,
    target_pending_staff: int = 10,
) -> dict[str, Any]:
    """Deterministically populate enterprise-scale synthetic hospital tables without breaking existing rows."""
    t0 = time.perf_counter()
    rng = random.Random(seed)
    now = utc_now()
    now_iso = now.isoformat()

    # Step 1: Ensure core demo accounts exist (skip gracefully if admin already bootstrapped).
    try:
        seed_hospital_demo(hospital, password, seed=seed, extra_patients=0, include_all_roles=True)
    except PermissionError:
        pass

    # Step 2: Precompute one cryptographic scrypt hash per role (~0.8s total instead of ~180s).
    role_hashes = {
        role: _password_hash(password)
        for role in (
            "PATIENT", "DOCTOR", "SURGEON", "NURSE", "PHARMACIST",
            "LAB_STAFF", "INVENTORY_MANAGER", "HOSPITAL_ADMIN", "STAFF",
        )
    }

    with hospital._transaction() as db:
        # Read existing core accounts so we preserve them cleanly and compute exact deltas.
        existing_patients = int(db.execute("SELECT COUNT(*) FROM hospital_patients").fetchone()[0])
        need_patients = max(0, target_patients - existing_patients)

        # Build enterprise staff roster (1,050 staff total across all hospital departments).
        staff_plan = [
            ("DOCTOR", "doc.ent", target_doctors, 1),
            ("SURGEON", "surg.ent", target_surgeons, 1),
            ("NURSE", "nurse.ent", target_nurses, 1),
            ("PHARMACIST", "pharm.ent", target_pharmacists, 1),
            ("LAB_STAFF", "lab.ent", target_lab_staff, 1),
            ("INVENTORY_MANAGER", "inv.ent", target_inventory_mgrs, 1),
            ("HOSPITAL_ADMIN", "hadm.ent", target_hosp_admins, 1),
            ("STAFF", "staff.ent", target_general_staff, 1),
            ("NURSE", "pending.ent", target_pending_staff, 0),
        ]

        staff_rows: list[tuple[Any, ...]] = []
        doctors_by_dept: dict[str, list[str]] = {d: [] for d in _CLINICAL_DEPTS}
        nurses_by_dept: dict[str, list[str]] = {d: [] for d in _CLINICAL_DEPTS}
        pharmacist_ids: list[str] = []
        lab_ids: list[str] = []

        for role, prefix, count, approved in staff_plan:
            pw_hash = role_hashes[role]
            for i in range(1, count + 1):
                uname = f"{prefix}{i:04d}"
                aid = f"{prefix.replace('.', '')}{i:04d}{'0' * 20}"[:32]
                if role == "SURGEON":
                    dept = "Surgery"
                elif role == "PHARMACIST":
                    dept = "Pharmacy"
                elif role == "LAB_STAFF":
                    dept = "Laboratory" if i % 3 != 0 else "Radiology"
                elif role == "INVENTORY_MANAGER":
                    dept = "Materials Management"
                elif role == "HOSPITAL_ADMIN":
                    dept = "Hospital Administration"
                else:
                    dept = _CLINICAL_DEPTS[(i - 1) % len(_CLINICAL_DEPTS)]
                staff_rows.append((aid, uname, pw_hash, role, dept, approved, None))
                if approved == 1:
                    if role in {"DOCTOR", "SURGEON"}:
                        doctors_by_dept.setdefault(dept, []).append(aid)
                    elif role == "NURSE":
                        nurses_by_dept.setdefault(dept, []).append(aid)
                    elif role == "PHARMACIST":
                        pharmacist_ids.append(aid)
                    elif role == "LAB_STAFF":
                        lab_ids.append(aid)

        db.executemany(
            "INSERT OR IGNORE INTO hospital_accounts VALUES (?, ?, ?, ?, ?, ?, ?)",
            staff_rows,
        )

        # Collect all approved doctors/nurses (including previously seeded ones) for realistic FK assignments.
        all_doctors = [
            r["id"] for r in db.execute(
                "SELECT id FROM hospital_accounts WHERE role IN ('DOCTOR','SURGEON') AND approved=1"
            )
        ]
        all_nurses = [
            r["id"] for r in db.execute(
                "SELECT id FROM hospital_accounts WHERE role='NURSE' AND approved=1"
            )
        ]

        # Build enterprise patients + multi-visit longitudinal clinical records.
        acct_rows: list[tuple[Any, ...]] = []
        rec_rows: list[tuple[Any, ...]] = []
        pat_rows: list[tuple[Any, ...]] = []
        assign_rows: list[tuple[Any, ...]] = []
        appt_rows: list[tuple[Any, ...]] = []
        consult_rows: list[tuple[Any, ...]] = []
        report_rows: list[tuple[Any, ...]] = []
        rx_rows: list[tuple[Any, ...]] = []
        lab_rows: list[tuple[Any, ...]] = []
        img_rows: list[tuple[Any, ...]] = []
        task_rows: list[tuple[Any, ...]] = []

        base_record_json = json.dumps({"assessments": [{"title": "Synthetic intake", "status": "Recorded"}], "appointments": [], "prescriptions": []})
        pat_pw_hash = role_hashes["PATIENT"]

        for idx in range(1, need_patients + 1):
            # Deterministic 32-hex synthetic UUIDs so re-runs are 100% idempotent
            acct_id = f"ae{seed:04x}{idx:026x}"[:32]
            pat_id = f"be{seed:04x}{idx:026x}"[:32]
            uname = f"patient.ent{idx:04d}"
            mrn = f"SYN-ENT-{idx:05d}"
            fname = rng.choice(_FIRST)
            lname = rng.choice(_LAST)
            dept = _CLINICAL_DEPTS[(idx - 1) % len(_CLINICAL_DEPTS)]
            dob = f"{rng.randint(1945, 2005)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"

            dept_docs = doctors_by_dept.get(dept) or all_doctors
            primary_doc = dept_docs[(idx - 1) % len(dept_docs)]
            dept_nurses = nurses_by_dept.get(dept) or all_nurses
            primary_nurse = dept_nurses[(idx - 1) % len(dept_nurses)]

            acct_rows.append((acct_id, uname, pat_pw_hash, "PATIENT", "Patient", 1, pat_id))
            rec_rows.append((pat_id, base_record_json))
            pat_rows.append((pat_id, mrn, f"{fname} {lname} (Synthetic #{idx})", dob, dept, primary_doc, now_iso))

            # Assign 1 doctor, 1 nurse, plus pharmacist/lab staff per patient (strict least-privilege isolation!)
            assign_rows.append((primary_doc, pat_id))
            assign_rows.append((primary_nurse, pat_id))
            if pharmacist_ids:
                assign_rows.append((pharmacist_ids[(idx - 1) % len(pharmacist_ids)], pat_id))
            if lab_ids:
                assign_rows.append((lab_ids[(idx - 1) % len(lab_ids)], pat_id))

            # 3 appointments per patient (2 historical completed + 1 upcoming scheduled)
            for a_i in range(3):
                is_future = a_i == 2
                delta = timedelta(days=rng.randint(2, 45)) if is_future else -timedelta(days=rng.randint(10, 180))
                appt_rows.append((
                    f"APPT-E{idx:04d}-{a_i + 1}",
                    pat_id,
                    primary_doc,
                    dept,
                    "Scheduled follow-up" if is_future else "Outpatient clinical visit",
                    (now + delta).isoformat(),
                    "Scheduled" if is_future else "Completed",
                    f"Synthetic {dept} appointment #{a_i + 1}.",
                ))

            # 3 longitudinal consultations per patient (~10% unreleased drafts for privacy testing)
            for c_i in range(3):
                released = 0 if (c_i == 2 and idx % 10 == 0) else 1
                consult_rows.append((
                    f"ENC-E{idx:04d}-{c_i + 1}",
                    pat_id,
                    primary_doc,
                    "SURGEON" if dept == "Surgery" else "DOCTOR",
                    dept,
                    rng.choice(_COMPLAINTS),
                    f"Synthetic longitudinal clinical note (visit {c_i + 1}) in {dept}.",
                    (now - timedelta(days=(3 - c_i) * 28 + rng.randint(0, 12))).isoformat(),
                    rng.choice(_FOLLOWUPS),
                    released,
                ))

            # 2 medical reports per patient
            for r_i in range(2):
                report_rows.append((
                    f"REP-E{idx:04d}-{r_i + 1}",
                    pat_id,
                    "Clinical Summary" if r_i == 0 else "Diagnostic Panel",
                    f"Synthetic {dept} Report #{r_i + 1}",
                    "Synthetic findings within documented reference bounds.",
                    "Final",
                    primary_doc,
                    (now - timedelta(days=15 * (r_i + 1))).isoformat(),
                    1,
                ))

            # 2 prescriptions per patient
            chosen_meds = rng.sample(_MEDS, 2)
            for m_i, (med, dose, freq) in enumerate(chosen_meds):
                rx_rows.append((
                    f"RX-E{idx:04d}-{m_i + 1}",
                    pat_id,
                    primary_doc,
                    med,
                    dose,
                    freq,
                    "Active" if m_i == 0 else "Completed",
                    (now - timedelta(days=20 * (m_i + 1))).isoformat(),
                    "Pharmacist Verified" if (idx + m_i) % 5 != 0 else "Pending Review",
                ))

            # 2–3 lab orders per patient (mix of VERIFIED and IN_ANALYSIS unreleased)
            chosen_labs = rng.sample(_LAB_TESTS, 2 if idx % 2 == 0 else 3)
            for l_i, (test_name, res_text) in enumerate(chosen_labs):
                is_pending = (l_i == len(chosen_labs) - 1 and idx % 4 == 0)
                lab_rows.append((
                    f"LAB-E{idx:04d}-{l_i + 1}",
                    pat_id,
                    primary_doc,
                    test_name,
                    "IN_ANALYSIS" if is_pending else "VERIFIED",
                    "Preliminary assay in progress." if is_pending else res_text,
                    0 if is_pending else 1,
                    "Laboratory",
                    (now - timedelta(days=rng.randint(1, 60))).isoformat(),
                ))

            # 1–2 imaging reports per patient
            img_count = 2 if idx % 2 == 0 else 1
            for im_i in range(img_count):
                mod, title, findings = _IMAGING[(idx + im_i) % len(_IMAGING)]
                img_rows.append((
                    f"IMG-E{idx:04d}-{im_i + 1}",
                    pat_id,
                    mod,
                    title,
                    findings,
                    f"pacs.hospital.internal/study/SYN-E{idx:04d}-{im_i + 1}",
                    1,
                    primary_doc,
                    (now - timedelta(days=rng.randint(3, 90))).isoformat(),
                ))

            # 1–2 nursing care tasks per patient
            t_type, t_desc = _TASKS[idx % len(_TASKS)]
            task_rows.append((
                f"TASK-E{idx:04d}-1",
                pat_id,
                primary_nurse,
                t_type,
                t_desc,
                "PENDING" if idx % 3 != 0 else "COMPLETED",
                f"Synthetic {dept} shift handover note for {mrn}.",
                (now + timedelta(hours=rng.randint(2, 48))).isoformat(),
            ))

        db.executemany("INSERT OR IGNORE INTO hospital_records VALUES (?, ?)", rec_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_accounts VALUES (?, ?, ?, ?, ?, ?, ?)", acct_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_patients VALUES (?, ?, ?, ?, ?, ?, ?)", pat_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_assignments VALUES (?, ?)", assign_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_appointments VALUES (?, ?, ?, ?, ?, ?, ?, ?)", appt_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_consultations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", consult_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_reports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", report_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_prescriptions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rx_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_lab_orders VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", lab_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_imaging_reports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", img_rows)
        db.executemany("INSERT OR IGNORE INTO hospital_care_tasks VALUES (?, ?, ?, ?, ?, ?, ?, ?)", task_rows)

        # Seed 30 synthetic pending replenishment requests for low-stock items
        low_items = [
            r["item_id"] for r in db.execute(
                "SELECT item_id FROM hospital_inventory WHERE quantity_available <= reorder_threshold ORDER BY item_id LIMIT 30"
            )
        ]
        rep_reqs = []
        for idx, item_id in enumerate(low_items, start=1):
            req_actor = all_nurses[idx % len(all_nurses)]
            rep_reqs.append((
                f"REQ-ENT-{idx:04d}",
                item_id,
                req_actor,
                "Materials Management",
                25 + (idx % 4) * 10,
                "Scheduled threshold replenishment request",
                "PENDING",
                None,
                now_iso,
            ))
        db.executemany(
            "INSERT OR IGNORE INTO hospital_replenishment_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rep_reqs,
        )

        # Verify zero foreign-key violations after bulk load
        fk_errors = db.execute("PRAGMA foreign_key_check").fetchall()
        counts = {
            t: int(db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
            for t in (
                "hospital_accounts", "hospital_patients", "hospital_assignments",
                "hospital_appointments", "hospital_consultations", "hospital_reports",
                "hospital_prescriptions", "hospital_lab_orders", "hospital_imaging_reports",
                "hospital_care_tasks", "hospital_inventory", "hospital_documents",
                "hospital_replenishment_requests",
            )
        }
        role_counts = {
            r["role"]: int(r["cnt"])
            for r in db.execute("SELECT role, COUNT(*) AS cnt FROM hospital_accounts GROUP BY role ORDER BY role")
        }

    elapsed_s = round(time.perf_counter() - t0, 2)
    return {
        "elapsed_seconds": elapsed_s,
        "foreign_key_violations": len(fk_errors),
        "counts": counts,
        "role_counts": role_counts,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed enterprise-scale synthetic hospital database.")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite DB path (default: data/threatmind.db)")
    parser.add_argument("--seed", type=int, default=42, help="Fixed RNG seed")
    parser.add_argument("--patients", type=int, default=1000, help="Target total synthetic patients")
    parser.add_argument("--password-env", default="", help="Optional env var name holding local synthetic password")
    args = parser.parse_args()

    if args.password_env:
        password = os.getenv(args.password_env, "")
        if len(password) < 12:
            print(f"Environment variable '{args.password_env}' must contain at least 12 characters.")
            return 2
    else:
        password = getpass("Local synthetic demo password (12+ characters): ")
        if len(password) < 12 or password != getpass("Confirm password: "):
            print("Password too short or confirmation did not match.")
            return 2

    hospital = create_hospital_backend(db_path=Path(args.db))
    try:
        summary = seed_enterprise_scale(hospital, password, seed=args.seed, target_patients=args.patients)
        print(json.dumps(summary, indent=2))
        return 0 if summary["foreign_key_violations"] == 0 else 1
    finally:
        hospital.close()


if __name__ == "__main__":
    raise SystemExit(main())
