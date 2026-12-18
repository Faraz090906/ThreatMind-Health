"""Create reproducible synthetic hospital accounts & relational data locally.

Passwords are never written in plaintext or hardcoded in source control.
Usage:
  python -m scripts.seed_hospital_demo
  python -m scripts.seed_hospital_demo --extra-patients 20 --seed 42 --db data/threatmind.db
"""
from __future__ import annotations

import argparse
from getpass import getpass

from backend.hospital_runtime import create_hospital_backend, seed_hospital_demo
from backend.storage import DEFAULT_DB_PATH


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed synthetic ThreatMind Health hospital database.")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite DB path (default: data/threatmind.db)")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    parser.add_argument("--extra-patients", type=int, default=0, help="Additional synthetic patients to generate")
    args = parser.parse_args()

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
            extra_patients=args.extra_patients,
            include_all_roles=True,
        )
        print("Synthetic 9-role hospital dataset created:")
        print("  DB:", args.db)
        print("  Seed:", ids["seed"])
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
