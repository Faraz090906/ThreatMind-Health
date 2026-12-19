"""Create reproducible synthetic hospital accounts & relational data locally.

Passwords are never written in plaintext or hardcoded in source control.
Usage:
  python -m scripts.seed_hospital_demo
  python -m scripts.seed_hospital_demo --extra-patients 20 --seed 42 --db data/threatmind.db
"""
from __future__ import annotations

import argparse
from getpass import getpass

from hospital_app.backend.hospital_runtime import create_hospital_backend, seed_hospital_demo
from backend.storage import DEFAULT_DB_PATH


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed synthetic ThreatMind Health hospital database.")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite DB path (default: data/threatmind.db)")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    parser.add_argument("--scale", choices=("demo", "vast"), default="demo", help="demo=core patients, vast=50+ patients & full relational cohort")
    parser.add_argument("--extra-patients", type=int, default=None, help="Override additional synthetic patient count")
    args = parser.parse_args()

    extra = args.extra_patients if args.extra_patients is not None else (50 if args.scale == "vast" else 0)

    password = getpass("Local synthetic demo password (12+ characters): ")
    if len(password) < 12 or password != getpass("Confirm password: "):
        print("Password too short or confirmation did not match.")
        return 2

    hospital = create_hospital_backend(db_path=args.db)
    try:
        ids = seed_hospital_demo(
            hospital,
            password,
            seed=args.seed,
            extra_patients=extra,
            include_all_roles=True,
        )
        print(f"Synthetic 9-role hospital dataset created (scale={args.scale}):")
        print("  DB:", args.db)
        print("  Seed:", ids["seed"])
        print("  Catalog loaded from: data/hospital_catalog.json (14 depts, 24 docs, 42 inventory items, 10 guidelines, 6 integrations)")
        print("  Accounts: security.demo, hospital.admin, patient.demo, patient.other,")
        print("            doctor.demo, surgeon.demo, nurse.demo, pharmacist.demo, lab.demo, inventory.demo, staff.demo")
        print("  Primary synthetic patient ref:", ids["patient_id"])
        if ids["extra_patient_ids"]:
            print("  Additional synthetic patients:", len(ids["extra_patient_ids"]))
        return 0
    except PermissionError:
        print("Setup refused. An administrator already exists. Existing data was not reset.")
        return 1
    finally:
        hospital.close()


if __name__ == "__main__":
    raise SystemExit(main())
