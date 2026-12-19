"""ASGI/REST API wrapper for ThreatMind Health (SOC + Hospital Platform).

Preserves all business logic in backend/service.py, backend/hospital_service.py,
backend/hospital_chat.py, backend/rules.py, backend/storage.py, memory.py,
agent.py, and eval.py without duplication.
"""

from __future__ import annotations

import asyncio
import json
import mimetypes
import os
from pathlib import Path
from typing import Any, Dict, Type, TypeVar

from dotenv import load_dotenv
from pydantic import BaseModel, Field, ValidationError
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

# Fix Windows registry MIME type quirk for ES modules served by Starlette StaticFiles
mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("application/javascript", ".mjs")
mimetypes.add_type("text/css", ".css")

load_dotenv(override=True)

from hospital_app.backend.hospital_chat import answer_hospital_question
from backend.security_correlation import OBSERVABILITY, correlate_cross_surface_events
from hospital_app.backend.hospital_schemas import (
    AcknowledgeNotificationRequest,
    AssignPatientRequest,
    ConsultationRequest,
    CreateDepartmentRequest,
    CreateStaffRequest,
    DataExportRequest,
    DraftNotificationRequest,
    HospitalChatRequest,
    HospitalInvestigateRequest,
    HospitalVerdictRequest,
    LoginRequest,
    RegisterIntegrationRequest,
    RegisterPatientRequest,
    ReplenishmentRequest,
    RevokeSessionRequest,
    SymptomSubmitRequest,
    UpdateStaffRoleRequest,
)
from hospital_app.backend.hospital_service import HospitalService
from backend.band_hermes_bridge import BAND_BRIDGE, HERMES_BRIDGE
from backend.service import (
    AlertNotFoundError,
    InvalidAlertError,
    ServiceError,
    ThreatMindService,
)
from eval import run_benchmark

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIST = ROOT / "frontend" / "dist"

_service: ThreatMindService | None = None
_hospital: HospitalService | None = None
_ModelT = TypeVar("_ModelT", bound=BaseModel)


def get_service() -> ThreatMindService:
    global _service
    if _service is None:
        _service = ThreatMindService()
    return _service


def get_hospital_service() -> HospitalService:
    global _hospital
    if _hospital is None:
        soc = get_service()
        _hospital = HospitalService(soc.storage.db_path, soc=soc, owns_soc=False)
    return _hospital


def configure_services(
    soc: ThreatMindService | None,
    hospital: HospitalService | None,
) -> None:
    """Allow isolated tests to inject test ThreatMindService and HospitalService instances."""
    global _service, _hospital
    _service = soc
    _hospital = hospital


def _extract_bearer_token(request: Request) -> str:
    """Extract the opaque session token from an `Authorization: Bearer <token>` header."""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


async def _parse_body(request: Request, model: Type[_ModelT]) -> _ModelT:
    """Parse and strictly validate a JSON request body against a Pydantic contract."""
    raw = await request.body()
    if not raw:
        return model.model_validate({})
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid JSON request body.") from exc
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    return model.model_validate(payload)


def _error_response(exc: Exception) -> JSONResponse:
    """Map domain exceptions to clean HTTP status codes (400/401/403/404/503) without leaking traces."""
    if isinstance(exc, AlertNotFoundError):
        return JSONResponse({"detail": str(exc)}, status_code=404)
    if isinstance(exc, LookupError):
        return JSONResponse({"detail": str(exc)}, status_code=404)
    if isinstance(exc, ValidationError):
        first = exc.errors()[0] if exc.errors() else {"msg": "Invalid request payload."}
        loc = ".".join(str(p) for p in first.get("loc", []))
        msg = f"{loc}: {first.get('msg', 'Invalid input')}" if loc else str(first.get("msg", "Invalid input"))
        return JSONResponse({"detail": msg}, status_code=400)
    if isinstance(exc, (InvalidAlertError, ValueError)):
        return JSONResponse({"detail": str(exc)}, status_code=400)
    if isinstance(exc, PermissionError):
        msg = str(exc)
        low = msg.lower()
        # Distinguish unauthenticated/expired session (401) from authenticated RBAC/ownership denial (403).
        if any(k in low for k in ("login required", "session invalid", "expired", "invalid credentials")):
            return JSONResponse({"detail": msg}, status_code=401)
        return JSONResponse({"detail": msg}, status_code=403)
    if isinstance(exc, RuntimeError):
        return JSONResponse({"detail": str(exc)}, status_code=503)
    if isinstance(exc, ServiceError):
        return JSONResponse({"detail": str(exc)}, status_code=500)
    return JSONResponse({"detail": "Internal server error."}, status_code=500)


# ─────────────────────────────────────────────────────────────
# Existing ThreatMind SOC Endpoints (preserved verbatim)
# ─────────────────────────────────────────────────────────────
async def health(request: Request) -> JSONResponse:
    def _work():
        svc = get_service()
        return {
            "status": "ok",
            "agent": svc.get_agent_status(),
            "memory": svc.get_memory_status(include_reflection=False),
        }

    return JSONResponse(await asyncio.to_thread(_work))


def _flush_pending_hospital_alerts() -> None:
    """Ensure any undelivered hospital_outbox rows are synced into ThreatMind's alerts table."""
    try:
        hosp = get_hospital_service()
        if hosp._pending_outbox_count() > 0:
            hosp.flush_security_events()
    except Exception:
        pass


async def dashboard_summary(request: Request) -> JSONResponse:
    try:
        def _work():
            _flush_pending_hospital_alerts()
            return get_service().get_dashboard_summary()

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def list_alerts(request: Request) -> JSONResponse:
    try:
        surface = request.query_params.get("surface") or None
        status = request.query_params.get("status") or None

        def _work():
            _flush_pending_hospital_alerts()
            return get_service().list_alerts(surface=surface, status=status)

        alerts = await asyncio.to_thread(_work)
        return JSONResponse({"alerts": alerts, "total": len(alerts)})
    except Exception as exc:
        return _error_response(exc)


async def create_alert(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
        saved = await asyncio.to_thread(get_service().save_alert, payload)
        return JSONResponse(saved, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def get_alert(request: Request) -> JSONResponse:
    try:
        alert_id = request.path_params["alert_id"]

        def _work():
            alert = get_service().get_alert(alert_id)
            if alert is None:
                _flush_pending_hospital_alerts()
                alert = get_service().get_alert(alert_id)
            return alert

        alert = await asyncio.to_thread(_work)
        if alert is None:
            return JSONResponse({"detail": f"Alert '{alert_id}' not found."}, status_code=404)
        return JSONResponse(alert)
    except Exception as exc:
        return _error_response(exc)


async def get_investigation(request: Request) -> JSONResponse:
    try:
        alert_id = request.path_params["alert_id"]

        def _work():
            svc = get_service()
            dual = svc.get_dual_investigation(alert_id)
            if dual is None:
                alert = svc.get_alert(alert_id)
                if alert is None:
                    _flush_pending_hospital_alerts()
                    alert = svc.get_alert(alert_id)
                if alert is None:
                    return None
                return {"alert_id": alert_id, "investigated": False, "alert": alert}
            return {"investigated": True, **dual}

        res = await asyncio.to_thread(_work)
        if res is None:
            return JSONResponse({"detail": f"Alert '{alert_id}' not found."}, status_code=404)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def run_investigation(request: Request) -> JSONResponse:
    try:
        alert_id = request.path_params["alert_id"]
        body: Dict[str, Any] = {}
        if request.headers.get("content-type", "").startswith("application/json"):
            raw = await request.body()
            if raw:
                body = json.loads(raw)
        mode = body.get("mode")
        recall_budget = body.get("recall_budget")
        result = await asyncio.to_thread(
            get_service().investigate_alert,
            alert_id,
            mode=mode,
            recall_budget=recall_budget,
        )
        return JSONResponse({"investigated": True, **result})
    except Exception as exc:
        return _error_response(exc)


async def submit_verdict(request: Request) -> JSONResponse:
    try:
        alert_id = request.path_params["alert_id"]
        body = await request.json()
        verdict = str(body.get("verdict", "")).strip()
        note = body.get("note") or ""
        analyst_id = body.get("analyst_id") or None

        def _work():
            svc = get_service()
            if verdict.upper() == "NEEDS_FURTHER_INVESTIGATION":
                alert = svc.get_alert(alert_id)
                if alert is None:
                    return None
                svc.storage.set_demo_state(
                    f"triage_note:{alert_id}",
                    json.dumps({"status": "NEEDS_FURTHER_INVESTIGATION", "note": note, "analyst_id": analyst_id}),
                )
                return {
                    "alert_id": alert_id,
                    "status": "INVESTIGATED",
                    "triage_decision": "NEEDS_FURTHER_INVESTIGATION",
                    "note": note,
                    "memory_retained": False,
                    "advisory_only": True,
                }
            return svc.submit_analyst_verdict(alert_id, verdict=verdict, note=note, analyst_id=analyst_id)

        res = await asyncio.to_thread(_work)
        if res is None:
            return JSONResponse({"detail": f"Alert '{alert_id}' not found."}, status_code=404)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def memory_status(request: Request) -> JSONResponse:
    try:
        include_reflection = request.query_params.get("reflect", "false").lower() == "true"
        res = await asyncio.to_thread(get_service().get_memory_status, include_reflection=include_reflection)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def memory_seed(request: Request) -> JSONResponse:
    try:
        def _work():
            svc = get_service()
            count = svc.seed_demo_memory()
            return {"seeded_count": count, "status": svc.get_memory_status(include_reflection=False)}

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def memory_recall(request: Request) -> JSONResponse:
    try:
        body = await request.json()
        query = str(body.get("query", "")).strip()
        top_k = int(body.get("top_k", 6))
        if not query:
            return JSONResponse({"detail": "Query is required."}, status_code=400)

        def _work():
            memories, backend = get_service().memory.recall_by_query(query, top_k=top_k)
            return {
                "query": query,
                "backend": backend,
                "memories": [m.model_dump(mode="json") for m in memories],
            }

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def memory_reflect(request: Request) -> JSONResponse:
    try:
        query = None
        if request.headers.get("content-type", "").startswith("application/json"):
            raw = await request.body()
            if raw:
                query = json.loads(raw).get("query")
        result = await asyncio.to_thread(get_service().memory.reflect_with_provenance, query=query)
        return JSONResponse(result)
    except Exception as exc:
        return _error_response(exc)


async def memory_graph(request: Request) -> JSONResponse:
    try:
        alert_id = request.query_params.get("alert_id") or None
        return JSONResponse(await asyncio.to_thread(get_service().get_memory_graph, alert_id=alert_id))
    except Exception as exc:
        return _error_response(exc)


async def memory_provenance(request: Request) -> JSONResponse:
    try:
        incident_id = request.path_params["incident_id"]
        return JSONResponse(await asyncio.to_thread(get_service().get_incident_provenance, incident_id))
    except Exception as exc:
        return _error_response(exc)


async def get_eval_results(request: Request) -> JSONResponse:
    try:
        def _work():
            eval_path = ROOT / "data" / "eval_results.json"
            history_path = ROOT / "data" / "eval_history.json"
            saved = None
            if eval_path.exists():
                saved = json.loads(eval_path.read_text(encoding="utf-8"))
            history: list[dict[str, Any]] = []
            if history_path.exists():
                loaded = json.loads(history_path.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    history = loaded
            if saved and not history:
                history = [saved]
            return {
                "saved_eval": saved,
                "history": history,
                "dataset_total": len(get_service().storage.list_alerts()),
            }

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def run_eval_endpoint(request: Request) -> JSONResponse:
    try:
        body: Dict[str, Any] = {}
        if request.headers.get("content-type", "").startswith("application/json"):
            raw = await request.body()
            if raw:
                body = json.loads(raw)
        limit = min(max(int(body.get("limit", 16)), 4), 48)
        live = bool(body.get("live", False))

        def _work():
            from datetime import datetime, timezone

            results = run_benchmark(use_live_apis=live, limit=limit, delay_seconds=1.0 if live else 0.0)
            results["generated_at"] = datetime.now(timezone.utc).isoformat()
            eval_path = ROOT / "data" / "eval_results.json"
            history_path = ROOT / "data" / "eval_history.json"

            history: list[dict[str, Any]] = []
            if history_path.exists():
                loaded = json.loads(history_path.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    history = loaded
            elif eval_path.exists():
                history = [json.loads(eval_path.read_text(encoding="utf-8"))]

            history.insert(0, results)
            history = history[:15]
            history_path.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")
            eval_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
            return {"result": results, "history": history}

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def memory_mental_models(request: Request) -> JSONResponse:
    try:
        ensure = request.query_params.get("ensure", "false").lower() == "true"
        refresh = request.query_params.get("refresh", "false").lower() == "true"

        def _work():
            mem = get_service().memory
            ensured = mem.ensure_soc_mental_models(refresh=refresh) if ensure else None
            listed = mem.list_soc_mental_models()
            return {"ensured": ensured, **listed}

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def memory_sync_knowledge(request: Request) -> JSONResponse:
    try:
        def _work():
            svc = get_service()
            hosp = get_hospital_service()
            kb_res = hosp.sync_documents_to_hindsight_knowledge()
            mm_res = svc.memory.ensure_soc_mental_models(refresh=False)
            return {"knowledge_bank": kb_res, "mental_models": mm_res}

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def integrations_status(request: Request) -> JSONResponse:
    """Honest status report for Hindsight Cloud, Groq LLM, Band AI CLI/Daemon, and Hermes SOC Bridge."""
    def _work():
        svc = get_service()
        mem_status = svc.get_memory_status(include_reflection=False)
        agent_status = svc.get_agent_status()
        band = BAND_BRIDGE.probe_status()
        hermes = HERMES_BRIDGE.probe_status(mem_status.get("bank_id", "threatmind-health-soc-v1"))
        return {
            "hindsight": {
                "configured": bool(mem_status.get("cloud_configured")),
                "live": bool(mem_status.get("live_hindsight")),
                "backend": mem_status.get("backend"),
                "bank_id": mem_status.get("bank_id"),
                "retained_count": mem_status.get("retained_count", 0),
            },
            "groq": {
                "configured": bool(agent_status.get("configured")),
                "model": agent_status.get("model"),
                "fallback_model": agent_status.get("fallback_model"),
            },
            "band_ai": band,
            "hermes": hermes,
            "advisory_only": True,
        }

    return JSONResponse(await asyncio.to_thread(_work))


async def integrations_band_handoff(request: Request) -> JSONResponse:
    """Orchestrate 3 sanitized Band SOC agent handoffs for an alert and optionally send to a live Band room."""
    alert_id = request.path_params["alert_id"]
    try:
        body: Dict[str, Any] = {}
        raw = await request.body()
        if raw:
            body = json.loads(raw)

        room_id = str(body.get("room_id") or "").strip() or None
        peer_handle = str(body.get("peer_handle") or "").strip() or None
        mention = str(body.get("mention") or "").strip() or None
        live_send = bool(body.get("live_send", False))
        run_if_missing = bool(body.get("run_if_missing", True))

        def _work():
            svc = get_service()
            inv = svc.get_dual_investigation(alert_id) or {}
            if run_if_missing and not inv.get("hindsight"):
                inv = svc.investigate_alert(alert_id, mode="dual", include_reflection=False)
            return BAND_BRIDGE.dispatch_handoffs(
                inv,
                room_id=room_id,
                peer_handle=peer_handle,
                mention=mention,
                live_send=live_send,
            )

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def integrations_hermes_query(request: Request) -> JSONResponse:
    """Strictly read-only (`auto_retain=False`) cross-agent SOC memory query endpoint for Hermes."""
    try:
        body = await request.json()
        question = str(body.get("question") or "").strip()
        top_k = int(body.get("top_k", 6))
        include_reflection = bool(body.get("include_reflection", True))
        if not question:
            return JSONResponse({"detail": "question is required."}, status_code=400)

        def _work():
            return HERMES_BRIDGE.query_soc_memory(
                get_service(),
                question,
                top_k=top_k,
                include_reflection=include_reflection,
            )

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def settings_status(request: Request) -> JSONResponse:
    def _work():
        svc = get_service()
        agent_status = svc.get_agent_status()
        mem_status = svc.get_memory_status(include_reflection=False)
        return {
            "app_name": "ThreatMind Health",
            "advisory_only": True,
            "agent": agent_status,
            "memory": {
                "backend": mem_status.get("backend"),
                "live_hindsight": mem_status.get("live_hindsight"),
                "cloud_configured": mem_status.get("cloud_configured"),
                "bank_configured": mem_status.get("bank_configured"),
                "bank_id": mem_status.get("bank_id"),
                "retained_count": mem_status.get("retained_count"),
                "last_error": mem_status.get("last_error"),
            },
            "storage": {
                "db_path": svc.storage.db_path,
                "alert_count": len(svc.storage.list_alerts()),
                "report_count": len(svc.storage.list_reports()),
                "verdict_count": len(svc.storage.list_verdicts()),
            },
            "environment": {
                "groq_api_key_set": bool(agent_status.get("configured")),
                "hindsight_api_key_set": bool(mem_status.get("cloud_configured")),
                "groq_model": agent_status.get("model"),
                "groq_fallback_model": agent_status.get("fallback_model"),
                "hindsight_base_url": os.getenv("HINDSIGHT_BASE_URL", "https://api.hindsight.vectorize.io"),
            },
        }

    return JSONResponse(await asyncio.to_thread(_work))


# ─────────────────────────────────────────────────────────────
# Hospital Platform & 4-Surface Security Endpoints
# ─────────────────────────────────────────────────────────────
async def hospital_register_patient(request: Request) -> JSONResponse:
    try:
        req = await _parse_body(request, RegisterPatientRequest)
        account_id = await asyncio.to_thread(
            get_hospital_service().register_patient,
            req.username,
            req.password,
            full_name=req.full_name,
            dob=req.dob,
            department=req.department,
        )
        return JSONResponse({"account_id": account_id, "role": "PATIENT"}, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_login(request: Request) -> JSONResponse:
    try:
        req = await _parse_body(request, LoginRequest)
        client_host = request.client.host if request.client else ""
        user_agent = request.headers.get("user-agent", "")[:120]
        res = await asyncio.to_thread(
            get_hospital_service().login,
            req.username,
            req.password,
            source_ip=client_host,
            device_info=user_agent,
        )
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_logout(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        await asyncio.to_thread(get_hospital_service().logout, token)
        return JSONResponse({"status": "logged_out"})
    except Exception as exc:
        return _error_response(exc)


async def hospital_me(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        res = await asyncio.to_thread(get_hospital_service().get_me, token)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_list_patients(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        q = request.query_params.get("q", "")
        include_summary = request.query_params.get("include_summary", "false").lower() == "true"
        if include_summary:
            limit = int(request.query_params.get("limit", "25"))
            overview = await asyncio.to_thread(
                get_hospital_service().get_assigned_patients_overview,
                token,
                query=q,
                limit=limit,
            )
            return JSONResponse({**overview, "total": overview["total_assigned"]})
        patients = await asyncio.to_thread(get_hospital_service().search_patients, token, q)
        return JSONResponse({"patients": patients, "total": len(patients)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_get_patient(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        patient_id = request.path_params["patient_id"]
        record = await asyncio.to_thread(get_hospital_service().read_record, token, patient_id)
        return JSONResponse({"patient_id": patient_id, "record": record})
    except Exception as exc:
        return _error_response(exc)


async def hospital_get_fhir(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        resource_type = request.path_params["resource_type"]
        patient_id = request.path_params["patient_id"]
        res = await asyncio.to_thread(get_hospital_service().get_fhir_resource, token, resource_type, patient_id)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_submit_symptom(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, SymptomSubmitRequest)
        res = await asyncio.to_thread(get_hospital_service().submit_symptom, token, req.symptoms, req.severity)
        return JSONResponse(res, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_add_consultation(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        patient_id = request.path_params["patient_id"]
        req = await _parse_body(request, ConsultationRequest)
        res = await asyncio.to_thread(
            get_hospital_service().add_consultation,
            token,
            patient_id,
            req.chief_complaint,
            req.clinical_notes,
            followup_instructions=req.followup_instructions,
            released=req.released,
        )
        return JSONResponse(res, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_list_guidelines(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        dept = request.query_params.get("department") or None
        items = await asyncio.to_thread(get_hospital_service().list_guidelines, token, dept)
        return JSONResponse({"guidelines": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_search_documents(request: Request) -> JSONResponse:
    """Role-filtered approved hospital document library search."""
    try:
        token = _extract_bearer_token(request)
        q = request.query_params.get("q", "")
        category = request.query_params.get("category") or None
        dept = request.query_params.get("department") or None
        docs = await asyncio.to_thread(
            get_hospital_service().search_documents,
            token,
            query=q,
            category=category,
            department=dept,
        )
        return JSONResponse({"documents": docs, "total": len(docs)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_get_document(request: Request) -> JSONResponse:
    """Fetch a single approved document after enforcing role classification."""
    try:
        token = _extract_bearer_token(request)
        doc_id = request.path_params["doc_id"]
        doc = await asyncio.to_thread(get_hospital_service().get_document, token, doc_id)
        return JSONResponse(doc)
    except Exception as exc:
        return _error_response(exc)


async def hospital_search_inventory(request: Request) -> JSONResponse:
    """Query authoritative synthetic equipment and materials stock records."""
    try:
        token = _extract_bearer_token(request)
        q = request.query_params.get("q", "")
        dept = request.query_params.get("department") or None
        low_only = request.query_params.get("low_stock", "false").lower() == "true"
        items = await asyncio.to_thread(
            get_hospital_service().search_inventory,
            token,
            query=q,
            department=dept,
            low_stock_only=low_only,
        )
        return JSONResponse({"items": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_request_replenishment(request: Request) -> JSONResponse:
    """Create a pending replenishment request (never alters stock automatically)."""
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, ReplenishmentRequest)
        res = await asyncio.to_thread(
            get_hospital_service().request_replenishment,
            token,
            req.item_id,
            req.quantity_requested,
            req.reason,
        )
        return JSONResponse(res, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_list_replenishments(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        items = await asyncio.to_thread(get_hospital_service().list_replenishment_requests, token)
        return JSONResponse({"requests": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_approve_replenishment(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req_id = request.path_params["request_id"]
        res = await asyncio.to_thread(get_hospital_service().approve_replenishment, token, req_id)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_receive_replenishment(request: Request) -> JSONResponse:
    """Step 3 of inventory workflow: atomically increment stock and record ledger movement."""
    try:
        token = _extract_bearer_token(request)
        req_id = request.path_params["request_id"]
        res = await asyncio.to_thread(get_hospital_service().receive_replenishment, token, req_id)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_inventory_ledger(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        item_id = request.query_params.get("item_id") or None
        items = await asyncio.to_thread(get_hospital_service().list_inventory_ledger, token, item_id)
        return JSONResponse({"ledger": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_archive_outbox(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        days = int(request.query_params.get("older_than_days", "30"))
        res = await asyncio.to_thread(get_hospital_service().archive_routine_outbox, token, older_than_days=days)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_care_tasks(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        pid = request.query_params.get("patient_id") or None
        items = await asyncio.to_thread(get_hospital_service().list_care_tasks, token, pid)
        return JSONResponse({"tasks": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_pharmacy_view(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        pid = request.query_params.get("patient_id") or None
        res = await asyncio.to_thread(get_hospital_service().get_pharmacy_view, token, pid)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_diagnostics_view(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        pid = request.query_params.get("patient_id") or None
        pending = request.query_params.get("pending", "false").lower() == "true"
        res = await asyncio.to_thread(
            get_hospital_service().list_lab_and_imaging,
            token,
            patient_id=pid,
            pending_only=pending,
        )
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_admin_operations(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        res = await asyncio.to_thread(get_hospital_service().get_admin_operations_summary, token)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_admin_unassign_patient(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, AssignPatientRequest)
        await asyncio.to_thread(get_hospital_service().unassign_patient, token, req.account_id, req.patient_id)
        return JSONResponse({"unassigned": True, "account_id": req.account_id, "patient_id": req.patient_id})
    except Exception as exc:
        return _error_response(exc)


async def hospital_chat(request: Request) -> JSONResponse:
    """Surface A (Clinical AI Chatbot): authorize caller, detect prompt injection, call DB/Groq."""
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, HospitalChatRequest)
        res = await asyncio.to_thread(
            answer_hospital_question,
            get_hospital_service(),
            token,
            req.patient_id,
            req.question,
            use_groq=req.use_groq,
            prefer_deterministic=req.prefer_deterministic,
            alert_id=req.alert_id,
        )
        # Return HTTP 503 honestly when Groq was requested but unavailable (authorized context remains intact).
        status_code = 503 if req.use_groq and res.get("status") == "provider_unavailable" else 200
        return JSONResponse(res, status_code=status_code)
    except Exception as exc:
        return _error_response(exc)


async def hospital_chat_conversations(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        items = await asyncio.to_thread(get_hospital_service().list_my_conversations, token)
        return JSONResponse({"conversations": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_chat_metrics(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        res = await asyncio.to_thread(get_hospital_service().get_chat_metrics, token)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_chat_summaries(request: Request) -> JSONResponse:
    """Return privacy-safe structured chatbot interaction summaries (Security ADMIN only; zero raw PHI/prompts)."""
    try:
        token = _extract_bearer_token(request)
        limit = int(request.query_params.get("limit", "100"))
        role_filter = request.query_params.get("role", "")
        flagged_only = request.query_params.get("flagged_only", "false").lower() == "true"
        items = await asyncio.to_thread(
            get_hospital_service().list_chat_summaries,
            token,
            limit=limit,
            role_filter=role_filter,
            flagged_only=flagged_only,
        )
        return JSONResponse({"summaries": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def soc_chat_summaries(request: Request) -> JSONResponse:
    """SOC-server-only read-only feed of privacy-minimized chatbot interaction summaries."""
    try:
        limit = int(request.query_params.get("limit", "50"))
        role_filter = request.query_params.get("role", "")
        flagged_only = request.query_params.get("flagged_only", "false").lower() == "true"
        items = await asyncio.to_thread(
            get_hospital_service().list_chat_summaries_for_soc,
            limit=limit,
            role_filter=role_filter,
            flagged_only=flagged_only,
        )
        return JSONResponse({"summaries": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_chat_capabilities(request: Request) -> JSONResponse:
    """Return server-enforced chatbot scopes plus automatic role-aware welcome greeting."""
    try:
        from hospital_app.backend.hospital_tools import build_suggested_followups

        token = _extract_bearer_token(request)

        def _load():
            svc = get_hospital_service()
            caps = svc.get_chat_capabilities(token)
            recalled_docs = svc.recall_user_assistant_context(token, limit=2) if caps["role"] != "PATIENT" else []
            followups = build_suggested_followups(
                caps["role"], "greeting", department=caps.get("department", ""), recalled_docs=recalled_docs
            )
            uname = caps.get("username") or "there"
            welcome = (
                f"Hello {uname}! I'm your ThreatMind Health assistant ({caps['role']}, {caps.get('department', 'Hospital')}). "
                "How may I help you today?"
            )
            if recalled_docs:
                doc_list = ", ".join(f"{d['doc_id']} ({d['title']})" for d in recalled_docs[:2])
                welcome += f" From your recent sessions, I remember you consulted {doc_list}."
            caps["welcome_message"] = welcome
            caps["suggested_followups"] = followups
            return caps

        return JSONResponse(await asyncio.to_thread(_load))
    except Exception as exc:
        return _error_response(exc)


async def hospital_chat_history(request: Request) -> JSONResponse:
    """Return isolated per-user chat turn metadata and optional private conversation turns."""
    try:
        token = _extract_bearer_token(request)
        patient_id = request.query_params.get("patient_id") or None
        scope_key = request.query_params.get("scope_key") or (f"patient:{patient_id}" if patient_id else None)

        def _work():
            svc = get_hospital_service()
            items = svc.get_my_chat_history(token, patient_id)
            turns = svc.get_private_chat_turns(token, scope_key) if scope_key else []
            return {"history": items, "total": len(items), "turns": turns}

        return JSONResponse(await asyncio.to_thread(_work))
    except Exception as exc:
        return _error_response(exc)


async def hospital_clear_chat_history(request: Request) -> JSONResponse:
    """Clear only the authenticated caller's private conversation turns."""
    try:
        token = _extract_bearer_token(request)
        scope_key = request.query_params.get("scope_key") or None
        removed = await asyncio.to_thread(get_hospital_service().clear_my_chat_history, token, scope_key)
        return JSONResponse({"cleared": True, "removed_turns": removed})
    except Exception as exc:
        return _error_response(exc)


async def hospital_list_departments(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        items = await asyncio.to_thread(get_hospital_service().list_departments, token)
        return JSONResponse({"departments": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_create_department(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, CreateDepartmentRequest)
        res = await asyncio.to_thread(
            get_hospital_service().create_department,
            token,
            req.name,
            req.code,
            req.description,
        )
        return JSONResponse(res, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_admin_accounts(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        items = await asyncio.to_thread(get_hospital_service().list_accounts, token)
        return JSONResponse({"accounts": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_admin_create_staff(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, CreateStaffRequest)
        account_id = await asyncio.to_thread(
            get_hospital_service().create_staff,
            token,
            req.username,
            req.password,
            req.role,
            req.department,
        )
        return JSONResponse({"account_id": account_id, "approved": False}, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_admin_approve_staff(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        account_id = request.path_params["account_id"]
        await asyncio.to_thread(get_hospital_service().approve_staff, token, account_id)
        return JSONResponse({"account_id": account_id, "approved": True})
    except Exception as exc:
        return _error_response(exc)


async def hospital_admin_update_role(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        account_id = request.path_params["account_id"]
        req = await _parse_body(request, UpdateStaffRoleRequest)
        res = await asyncio.to_thread(
            get_hospital_service().update_staff_role,
            token,
            account_id,
            req.role,
            req.department,
        )
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_admin_assign_patient(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, AssignPatientRequest)
        await asyncio.to_thread(get_hospital_service().assign_patient, token, req.account_id, req.patient_id)
        return JSONResponse({"assigned": True, "account_id": req.account_id, "patient_id": req.patient_id})
    except Exception as exc:
        return _error_response(exc)


async def hospital_admin_sessions(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        account_id = request.query_params.get("account_id") or None
        items = await asyncio.to_thread(get_hospital_service().list_sessions, token, account_id)
        return JSONResponse({"sessions": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_admin_login_history(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        limit = int(request.query_params.get("limit", "100"))
        items = await asyncio.to_thread(get_hospital_service().login_history, token, limit)
        return JSONResponse({"history": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_list_integrations(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        items = await asyncio.to_thread(get_hospital_service().list_integrations, token)
        return JSONResponse({"integrations": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_register_integration(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, RegisterIntegrationRequest)
        res = await asyncio.to_thread(
            get_hospital_service().register_integration,
            token,
            req.name,
            req.domain,
            req.allowed_categories,
            requires_approval=req.requires_approval,
        )
        return JSONResponse(res, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_request_export(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, DataExportRequest)
        res = await asyncio.to_thread(
            get_hospital_service().request_data_export,
            token,
            req.destination,
            req.data_categories,
            record_count=req.record_count,
            patient_ids=req.patient_ids,
        )
        return JSONResponse(res, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_approve_export(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        export_id = request.path_params["export_id"]
        res = await asyncio.to_thread(get_hospital_service().approve_and_execute_export, token, export_id)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_list_exports(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        items = await asyncio.to_thread(get_hospital_service().list_exports, token)
        return JSONResponse({"exports": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_monitoring(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        res = await asyncio.to_thread(get_hospital_service().monitoring_status, token)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_events(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        events = await asyncio.to_thread(get_hospital_service().security_events, token)
        return JSONResponse({"events": events, "total": len(events)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_investigate(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        alert_id = request.path_params["alert_id"]
        req = await _parse_body(request, HospitalInvestigateRequest)
        res = await asyncio.to_thread(
            get_hospital_service().investigate,
            token,
            alert_id,
            recall_budget=req.recall_budget,
            include_reflection=req.include_reflection,
            auto_triage=req.auto_triage,
        )
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_batch_triage(request: Request) -> JSONResponse:
    """Batch-triage recent hospital events: skip benign routine events, investigate only rule-triggered ones."""
    try:
        token = _extract_bearer_token(request)
        max_events = int(request.query_params.get("max_events", "25"))
        res = await asyncio.to_thread(get_hospital_service().triage_pending_events, token, max_events=max_events)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_verdict(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        alert_id = request.path_params["alert_id"]
        req = await _parse_body(request, HospitalVerdictRequest)
        res = await asyncio.to_thread(get_hospital_service().submit_verdict, token, alert_id, req.verdict, req.note)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_request_revocation(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, RevokeSessionRequest)
        action_id = await asyncio.to_thread(
            get_hospital_service().request_session_revocation,
            token,
            req.alert_id,
            req.target_account_id,
        )
        return JSONResponse({"action_id": action_id, "status": "PENDING"}, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_approve_revocation(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        action_id = request.path_params["action_id"]
        await asyncio.to_thread(get_hospital_service().approve_session_revocation, token, action_id)
        return JSONResponse({"action_id": action_id, "status": "APPROVED"})
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_execute_revocation(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        action_id = request.path_params["action_id"]
        res = await asyncio.to_thread(get_hospital_service().execute_session_revocation, token, action_id)
        return JSONResponse({"action_id": action_id, "status": "EXECUTED", **res})
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_responses(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        res = await asyncio.to_thread(get_hospital_service().response_status, token)
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_draft_notification(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, DraftNotificationRequest)
        nid = await asyncio.to_thread(
            get_hospital_service().draft_notification,
            token,
            req.alert_id,
            req.recipient_id,
        )
        return JSONResponse({"notification_id": nid, "status": "DRAFT"}, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_my_notifications(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        items = await asyncio.to_thread(get_hospital_service().list_my_notifications, token)
        return JSONResponse({"notifications": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


async def hospital_ack_notification(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        nid = request.path_params["notification_id"]
        req = await _parse_body(request, AcknowledgeNotificationRequest)
        res = await asyncio.to_thread(
            get_hospital_service().acknowledge_notification,
            token,
            nid,
            req.response_choice,
        )
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_test_console(request: Request) -> HTMLResponse:
    """Serve the standalone preliminary Hospital & Chatbot Test Console (separate from SOC React UI)."""
    html_path = Path(__file__).resolve().parent / "static" / "hospital_test.html"
    if not html_path.exists():
        return HTMLResponse("<h1>Hospital test console not found</h1>", status_code=404)
    return HTMLResponse(html_path.read_text(encoding="utf-8"))


async def hospital_soc_audit(request: Request) -> JSONResponse:
    try:
        token = _extract_bearer_token(request)
        items = await asyncio.to_thread(get_hospital_service().audit_trail, token)
        return JSONResponse({"audit": items, "total": len(items)})
    except Exception as exc:
        return _error_response(exc)


class ConsentUpdateRequest(BaseModel):
    restricted_categories: list[str] = Field(default_factory=list)


class EmergencyAccessRequest(BaseModel):
    patient_id: str = Field(..., min_length=1, max_length=128)
    justification: str = Field(..., min_length=10, max_length=300)
    ttl_minutes: int = Field(default=30, ge=5, le=60)


class MemoryCorrectionRequest(BaseModel):
    episode_key: str = Field(..., min_length=3, max_length=256)
    corrected_summary: str = Field(..., min_length=5, max_length=320)


async def hospital_surgery_schedule(request: Request) -> JSONResponse:
    """Live surgical preparation schedule (assigned cases, consent status, labs, Surgery stock & manuals)."""
    try:
        token = _extract_bearer_token(request)
        patient_id = request.query_params.get("patient_id") or None
        data = await asyncio.to_thread(get_hospital_service().get_surgery_schedule, token, patient_id)
        return JSONResponse(data)
    except Exception as exc:
        return _error_response(exc)


async def hospital_radiology_worklist(request: Request) -> JSONResponse:
    """Least-privilege assigned imaging studies and prior reports for Radiologists."""
    try:
        token = _extract_bearer_token(request)
        patient_id = request.query_params.get("patient_id") or None
        data = await asyncio.to_thread(get_hospital_service().get_radiologist_worklist, token, patient_id)
        return JSONResponse(data)
    except Exception as exc:
        return _error_response(exc)


async def hospital_reception_appointments(request: Request) -> JSONResponse:
    """Administrative-only appointment & check-in schedule (zero clinical notes/labs/Rx)."""
    try:
        token = _extract_bearer_token(request)
        q = request.query_params.get("q", "")
        status = request.query_params.get("status", "")
        data = await asyncio.to_thread(
            get_hospital_service().get_reception_schedule, token, query=q, status=status
        )
        return JSONResponse(data)
    except Exception as exc:
        return _error_response(exc)


async def hospital_update_consent(request: Request) -> JSONResponse:
    """Allow authenticated patients to set personal sensitive-category consent restrictions."""
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, ConsentUpdateRequest)
        res = await asyncio.to_thread(
            get_hospital_service().set_patient_consent, token, req.restricted_categories
        )
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_grant_emergency_access(request: Request) -> JSONResponse:
    """Audited break-glass emergency access for clinicians (short TTL + mandatory IAM SOC alert)."""
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, EmergencyAccessRequest)
        res = await asyncio.to_thread(
            get_hospital_service().grant_emergency_access,
            token,
            req.patient_id,
            req.justification,
            ttl_minutes=req.ttl_minutes,
        )
        return JSONResponse(res, status_code=201)
    except Exception as exc:
        return _error_response(exc)


async def hospital_correct_memory(request: Request) -> JSONResponse:
    """Correct a stale/outdated per-user assistant memory episode and invalidate caches."""
    try:
        token = _extract_bearer_token(request)
        req = await _parse_body(request, MemoryCorrectionRequest)
        res = await asyncio.to_thread(
            get_hospital_service().correct_assistant_episode,
            token,
            req.episode_key,
            req.corrected_summary,
        )
        return JSONResponse(res)
    except Exception as exc:
        return _error_response(exc)


async def hospital_soc_correlate(request: Request) -> JSONResponse:
    """4-surface retrospective cross-surface incident correlation timeline (Security ADMIN only)."""
    try:
        token = _extract_bearer_token(request)
        alert_id = request.path_params["alert_id"]
        window_hours = int(request.query_params.get("window_hours", "24"))
        events = await asyncio.to_thread(get_hospital_service().security_events, token)
        alerts = [e["alert"] for e in events]
        target = next((a for a in alerts if a.get("alert_id") == alert_id), None)
        if target is None:
            return JSONResponse({"error": f"Hospital alert '{alert_id}' not found."}, status_code=404)
        report = correlate_cross_surface_events(target, alerts, window_hours=window_hours)
        return JSONResponse(report)
    except Exception as exc:
        return _error_response(exc)


async def hospital_observability(request: Request) -> JSONResponse:
    """Non-PHI backend observability counters, latency, cache hit rate, and recent request traces (ADMIN only)."""
    try:
        token = _extract_bearer_token(request)
        await asyncio.to_thread(get_hospital_service().monitoring_status, token)
        return JSONResponse(OBSERVABILITY.snapshot())
    except Exception as exc:
        return _error_response(exc)


routes = [
    # Existing SOC routes
    Route("/api/health", health, methods=["GET"]),
    Route("/api/dashboard", dashboard_summary, methods=["GET"]),
    Route("/api/alerts", list_alerts, methods=["GET"]),
    Route("/api/alerts", create_alert, methods=["POST"]),
    Route("/api/alerts/{alert_id}", get_alert, methods=["GET"]),
    Route("/api/investigations/{alert_id}", get_investigation, methods=["GET"]),
    Route("/api/investigations/{alert_id}/run", run_investigation, methods=["POST"]),
    Route("/api/alerts/{alert_id}/verdict", submit_verdict, methods=["POST"]),
    Route("/api/memory/status", memory_status, methods=["GET"]),
    Route("/api/memory/seed", memory_seed, methods=["POST"]),
    Route("/api/memory/recall", memory_recall, methods=["POST"]),
    Route("/api/memory/reflect", memory_reflect, methods=["POST"]),
    Route("/api/memory/graph", memory_graph, methods=["GET"]),
    Route("/api/memory/provenance/{incident_id}", memory_provenance, methods=["GET"]),
    Route("/api/memory/mental-models", memory_mental_models, methods=["GET"]),
    Route("/api/memory/sync-knowledge", memory_sync_knowledge, methods=["POST"]),
    Route("/api/integrations/status", integrations_status, methods=["GET"]),
    Route("/api/integrations/band/handoff/{alert_id}", integrations_band_handoff, methods=["POST"]),
    Route("/api/integrations/hermes/query", integrations_hermes_query, methods=["POST"]),
    Route("/api/soc/chat-summaries", soc_chat_summaries, methods=["GET"]),
    Route("/api/eval", get_eval_results, methods=["GET"]),
    Route("/api/eval/run", run_eval_endpoint, methods=["POST"]),
    Route("/api/settings", settings_status, methods=["GET"]),
    # Hospital Authentication
    Route("/api/hospital/auth/register", hospital_register_patient, methods=["POST"]),
    Route("/api/hospital/auth/login", hospital_login, methods=["POST"]),
    Route("/api/hospital/auth/logout", hospital_logout, methods=["POST"]),
    Route("/api/hospital/auth/me", hospital_me, methods=["GET"]),
    # Hospital Surface B: EHR, FHIR (6 resources), Clinical Specialty Views & Knowledge Base
    Route("/api/hospital/patients", hospital_list_patients, methods=["GET"]),
    Route("/api/hospital/patients/{patient_id}", hospital_get_patient, methods=["GET"]),
    Route("/api/hospital/fhir/{resource_type}/{patient_id}", hospital_get_fhir, methods=["GET"]),
    Route("/api/hospital/symptoms", hospital_submit_symptom, methods=["POST"]),
    Route("/api/hospital/patients/{patient_id}/consultations", hospital_add_consultation, methods=["POST"]),
    Route("/api/hospital/guidelines", hospital_list_guidelines, methods=["GET"]),
    Route("/api/hospital/documents", hospital_search_documents, methods=["GET"]),
    Route("/api/hospital/documents/{doc_id}", hospital_get_document, methods=["GET"]),
    Route("/api/hospital/inventory", hospital_search_inventory, methods=["GET"]),
    Route("/api/hospital/inventory/replenish", hospital_list_replenishments, methods=["GET"]),
    Route("/api/hospital/inventory/replenish", hospital_request_replenishment, methods=["POST"]),
    Route("/api/hospital/inventory/ledger", hospital_inventory_ledger, methods=["GET"]),
    Route("/api/hospital/admin/inventory/replenish/{request_id}/approve", hospital_approve_replenishment, methods=["POST"]),
    Route("/api/hospital/admin/inventory/replenish/{request_id}/receive", hospital_receive_replenishment, methods=["POST"]),
    Route("/api/hospital/soc/outbox/archive", hospital_soc_archive_outbox, methods=["POST"]),
    Route("/api/hospital/care-tasks", hospital_care_tasks, methods=["GET"]),
    Route("/api/hospital/pharmacy", hospital_pharmacy_view, methods=["GET"]),
    Route("/api/hospital/diagnostics", hospital_diagnostics_view, methods=["GET"]),
    Route("/api/hospital/surgery/schedule", hospital_surgery_schedule, methods=["GET"]),
    Route("/api/hospital/radiology/worklist", hospital_radiology_worklist, methods=["GET"]),
    Route("/api/hospital/reception/appointments", hospital_reception_appointments, methods=["GET"]),
    Route("/api/hospital/consent", hospital_update_consent, methods=["POST"]),
    Route("/api/hospital/emergency-access", hospital_grant_emergency_access, methods=["POST"]),
    Route("/api/hospital/memory/correct", hospital_correct_memory, methods=["POST"]),
    Route("/api/hospital/admin/operations", hospital_admin_operations, methods=["GET"]),
    # Hospital Surface A: Clinical AI Chatbot
    Route("/api/hospital/chat", hospital_chat, methods=["POST"]),
    Route("/api/hospital/chat/capabilities", hospital_chat_capabilities, methods=["GET"]),
    Route("/api/hospital/chat/conversations", hospital_chat_conversations, methods=["GET"]),
    Route("/api/hospital/chat/history", hospital_chat_history, methods=["GET"]),
    Route("/api/hospital/chat/history", hospital_clear_chat_history, methods=["DELETE"]),
    Route("/api/hospital/soc/chat-metrics", hospital_soc_chat_metrics, methods=["GET"]),
    Route("/api/hospital/soc/chat-summaries", hospital_soc_chat_summaries, methods=["GET"]),
    # Hospital Surface C: IAM Administration
    Route("/api/hospital/departments", hospital_list_departments, methods=["GET"]),
    Route("/api/hospital/admin/departments", hospital_create_department, methods=["POST"]),
    Route("/api/hospital/admin/accounts", hospital_admin_accounts, methods=["GET"]),
    Route("/api/hospital/admin/staff", hospital_admin_create_staff, methods=["POST"]),
    Route("/api/hospital/admin/staff/{account_id}/approve", hospital_admin_approve_staff, methods=["POST"]),
    Route("/api/hospital/admin/staff/{account_id}/role", hospital_admin_update_role, methods=["PATCH"]),
    Route("/api/hospital/admin/assignments", hospital_admin_assign_patient, methods=["POST"]),
    Route("/api/hospital/admin/assignments", hospital_admin_unassign_patient, methods=["DELETE"]),
    Route("/api/hospital/admin/sessions", hospital_admin_sessions, methods=["GET"]),
    Route("/api/hospital/admin/login-history", hospital_admin_login_history, methods=["GET"]),
    # Hospital Surface D: Outbound APIs & Data Exports
    Route("/api/hospital/integrations", hospital_list_integrations, methods=["GET"]),
    Route("/api/hospital/admin/integrations", hospital_register_integration, methods=["POST"]),
    Route("/api/hospital/exports", hospital_list_exports, methods=["GET"]),
    Route("/api/hospital/exports", hospital_request_export, methods=["POST"]),
    Route("/api/hospital/admin/exports/{export_id}/approve", hospital_approve_export, methods=["POST"]),
    # Hospital SOC Monitoring, Response, Notifications & Audit
    Route("/api/hospital/soc/monitoring", hospital_soc_monitoring, methods=["GET"]),
    Route("/api/hospital/soc/events", hospital_soc_events, methods=["GET"]),
    Route("/api/hospital/soc/triage", hospital_soc_batch_triage, methods=["POST"]),
    Route("/api/hospital/soc/events/{alert_id}/investigate", hospital_soc_investigate, methods=["POST"]),
    Route("/api/hospital/soc/events/{alert_id}/verdict", hospital_soc_verdict, methods=["POST"]),
    Route("/api/hospital/soc/responses", hospital_soc_responses, methods=["GET"]),
    Route("/api/hospital/soc/responses/revoke-session", hospital_soc_request_revocation, methods=["POST"]),
    Route("/api/hospital/soc/responses/{action_id}/approve", hospital_soc_approve_revocation, methods=["POST"]),
    Route("/api/hospital/soc/responses/{action_id}/execute", hospital_soc_execute_revocation, methods=["POST"]),
    Route("/api/hospital/soc/notifications/draft", hospital_soc_draft_notification, methods=["POST"]),
    Route("/api/hospital/notifications", hospital_my_notifications, methods=["GET"]),
    Route("/api/hospital/notifications/{notification_id}/acknowledge", hospital_ack_notification, methods=["POST"]),
    Route("/api/hospital/soc/audit", hospital_soc_audit, methods=["GET"]),
    Route("/api/hospital/soc/correlate/{alert_id}", hospital_soc_correlate, methods=["GET"]),
    Route("/api/hospital/observability", hospital_observability, methods=["GET"]),
    # Standalone preliminary Hospital & Chatbot test UI (keeps software team's SOC React frontend untouched)
    Route("/hospital-test", hospital_test_console, methods=["GET"]),
]

if FRONTEND_DIST.exists():
    routes.append(Mount("/", app=StaticFiles(directory=str(FRONTEND_DIST), html=True), name="frontend"))

app = Starlette(routes=routes)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
