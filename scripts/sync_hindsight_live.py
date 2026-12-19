"""Populate and verify live Hindsight Cloud + Groq across SOC, Knowledge Bank, Mental Models, and Hospital Roles.

Reads GROQ_API_KEY and HINDSIGHT_API_KEY strictly from local environment / .env. Never logs or embeds secrets.
Usage:
    python scripts/sync_hindsight_live.py --live
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv

load_dotenv(ROOT / ".env", override=True)

from backend.service import ThreatMindService
from backend.storage import DEFAULT_DB_PATH
from hospital_app.backend.hospital_chat import answer_hospital_question
from hospital_app.backend.hospital_runtime import create_hospital_backend, seed_hospital_demo


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Hindsight + Groq deep sync & verification.")
    parser.add_argument("--live", action="store_true", help="Authorize live external Hindsight Cloud & Groq API calls.")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite DB path (defaults to data/threatmind.db).")
    parser.add_argument("--demo-password", default=os.getenv("THREATMIND_DEMO_PASSWORD", "ThreatMindDemo123!"))
    args = parser.parse_args()

    if not args.live:
        print("Pass --live to run live Hindsight Cloud and Groq API sync/verification.")
        return 2
    if not os.getenv("HINDSIGHT_API_KEY") or not os.getenv("GROQ_API_KEY"):
        print("GROQ_API_KEY and HINDSIGHT_API_KEY must be configured in environment or local .env.")
        return 2

    soc = ThreatMindService(db_path=args.db)
    hosp = create_hospital_backend(db_path=args.db, soc=soc)
    summary: dict[str, Any] = {
        "soc_bank_id": soc.memory.bank_id,
        "hindsight_configured": soc.memory.client is not None,
        "groq_configured": soc.agent.client is not None,
    }

    try:
        # 1. Seed curated SOC incidents & analyst verdicts into Hindsight Cloud SOC bank
        seed_res = soc.seed_demo_memory()
        summary["soc_seed"] = {
            "result": seed_res if isinstance(seed_res, dict) else {"seeded_count": seed_res},
            "bank_id": soc.memory.bank_id,
            "retained_count": len(soc.memory.records()),
        }

        # 2. Ensure & refresh persistent SOC Mental Models on Hindsight Cloud
        mm_res = soc.memory.ensure_soc_mental_models(refresh=True)
        summary["soc_mental_models"] = mm_res

        # 3. Live Hindsight reflect() with provenance on SOC bank
        refl = soc.memory.reflect_with_provenance(use_cache=False)
        summary["soc_reflection"] = {
            "is_cloud_reflection": refl.get("is_cloud_reflection", False),
            "backend": refl.get("backend"),
            "based_on_memories_count": len(refl.get("based_on_memories") or []),
            "based_on_directives_count": len(refl.get("based_on_directives") or []),
            "preview": str(refl.get("text") or "")[:240],
        }

        # 4. Run a real dual-mode Groq + Hindsight investigation on an existing demo alert
        alerts = soc.list_alerts()
        target_alert = next(
            (a for a in alerts if str(a.get("alert_id", "")).startswith("INC-")),
            alerts[0] if alerts else None,
        )
        if target_alert:
            inv = soc.investigate_alert(
                target_alert["alert_id"],
                mode="dual",
                include_reflection=True,
                recall_budget="mid",
            )
            summary["live_soc_dual_investigation"] = {
                "alert_id": target_alert["alert_id"],
                "memory_backend": inv.get("memory_backend"),
                "memory_is_live_hindsight": inv.get("memory_is_live_hindsight"),
                "recalled_count": len(inv.get("recalled_memories") or []),
                "reflection_live": bool((inv.get("reflection_info") or {}).get("is_cloud_reflection")),
                "stateless_risk": (inv.get("stateless") or {}).get("risk_level"),
                "hindsight_risk": (inv.get("hindsight") or {}).get("risk_level"),
                "agent_provider": inv.get("agent_provider"),
            }

        # 5. Sync all approved non-PHI hospital documents to Hindsight Knowledge Bank
        kb_res = hosp.sync_documents_to_hindsight_knowledge()
        summary["hospital_knowledge_bank"] = kb_res

        # 6. Exercise live Groq + Hindsight across key hospital roles (entity-linked retain + cross-session recall + reflect)
        role_runs: list[dict[str, Any]] = []
        demo_prompts = [
            ("surgeon.demo", "What should I prepare for my next surgery? Check manuals and equipment stock."),
            ("doctor.demo", "Summarize my assigned patients and relevant approved clinical guidelines."),
            ("nurse.demo", "What shift handover tasks and nursing protocols are pending for my assigned patients?"),
            ("pharmacist.demo", "Check pending prescription reviews, formulary guidance, and pharmacy stock."),
            ("lab.demo", "Show pending laboratory specimens and approved lab processing protocols."),
            ("inventory.demo", "Check department equipment stock levels, shortages, and replenishment SOPs."),
            ("patient.demo", "When is my next appointment and what follow-up instructions did my doctor record?"),
        ]
        for idx, (username, prompt) in enumerate(demo_prompts):
            if idx > 0:
                time.sleep(2.5)  # gentle Groq TPM pacing during batch live verification
            try:
                login = hosp.login(username, args.demo_password)
            except Exception as exc:
                role_runs.append({"username": username, "skipped": f"login_failed: {type(exc).__name__}"})
                continue
            tok = login["token"]
            try:
                r1 = answer_hospital_question(hosp, tok, None, prompt, use_groq=True)
                hosp.logout(tok)
                time.sleep(2.0)
                tok2 = hosp.login(username, args.demo_password)["token"]
                r2 = answer_hospital_question(
                    hosp,
                    tok2,
                    r1.get("patient_id"),
                    f"Follow-up on previous session: {prompt}",
                    use_groq=True,
                )
                role_runs.append(
                    {
                        "username": username,
                        "role": r1.get("role"),
                        "provider_t1": r1.get("provider"),
                        "provider_t2": r2.get("provider"),
                        "turn1_memory": r1.get("memory"),
                        "turn2_memory": r2.get("memory"),
                        "turn2_hindsight_calls": (r2.get("metrics") or {}).get("hindsight_calls", 0),
                        "turn2_groq_calls": (r2.get("metrics") or {}).get("groq_calls", 0),
                    }
                )
                hosp.logout(tok2)
            except Exception as exc:
                role_runs.append({"username": username, "error": f"{type(exc).__name__}: {str(exc)[:180]}"})

        summary["live_hospital_role_runs"] = role_runs
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        hosp.close()
        soc.close()


if __name__ == "__main__":
    raise SystemExit(main())
