"""Convert the original synthetic alert format to the shared Alert contract."""
from __future__ import annotations

import json
from pathlib import Path

SURFACES = {
    "clinical_ai": "CHATBOT_AI", "ehr_database": "EHR_DB",
    "identity_access": "IAM", "outbound_api": "OUTBOUND_API",
}


def to_shared(row: dict) -> dict:
    if "alert_id" in row:
        return row
    entities = row.get("entities", {})
    metadata = {k: v for k, v in entities.items() if k not in {
        "account_id", "source_ip", "app_id", "external_domain", "phi_types", "record_count"
    }}
    metadata.update({
        "title": row["title"], "expected_label": row.get("ground_truth_label"),
        "demo_role": row.get("demo_role", "queue"), "tags": row.get("tags", []),
        "chain_stage": row.get("chain_stage"), "is_custom": row.get("is_custom", False),
    })
    return {
        "alert_id": row["id"], "surface": SURFACES[row["surface"]],
        "timestamp": row["timestamp"], "account": entities.get("account_id") or "synthetic.unknown",
        "description": row["raw_event"], "source_ip": entities.get("source_ip") or None,
        "app_id": entities.get("app_id") or None, "external_domain": entities.get("external_domain") or None,
        "phi_types": entities.get("phi_types", []), "query_count": entities.get("record_count"),
        "metadata": metadata, "attack_chain_id": row.get("chain_id"),
    }


def to_original(row: dict) -> dict:
    if "id" in row:
        return row
    reverse = {v: k for k, v in SURFACES.items()}
    meta = row.get("metadata", {})
    entities = {k: meta.get(k, "") for k in ("user_role", "department", "target_department", "patient_cohort", "session_id")}
    entities.update(account_id=row["account"], app_id=row.get("app_id") or "", source_ip=row.get("source_ip") or "",
                    external_domain=row.get("external_domain") or "", phi_types=row.get("phi_types", []),
                    record_count=row.get("query_count") or 0, oauth_scopes=meta.get("oauth_scopes", []))
    return dict(id=row["alert_id"], surface=reverse[row["surface"]], timestamp=row["timestamp"],
                title=meta["title"], raw_event=row["description"], entities=entities,
                ground_truth_label=meta["expected_label"], chain_id=row.get("attack_chain_id"),
                chain_stage=meta.get("chain_stage"), demo_role=meta.get("demo_role", "queue"),
                tags=meta.get("tags", []), is_custom=meta.get("is_custom", False))


if __name__ == "__main__":
    path = Path(__file__).with_name("incidents.json")
    rows = json.loads(path.read_text(encoding="utf-8-sig"))
    path.write_text(json.dumps([to_shared(row) for row in rows], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
