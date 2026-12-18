"""Minimal ASGI/REST API wrapper around ThreatMindService and eval.py.

Preserves all business logic in backend/service.py, backend/rules.py,
backend/storage.py, memory.py, agent.py, and eval.py without duplication.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any, Dict

from dotenv import load_dotenv
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

load_dotenv(override=True)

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


def get_service() -> ThreatMindService:
    global _service
    if _service is None:
        _service = ThreatMindService()
    return _service


def _error_response(exc: Exception) -> JSONResponse:
    if isinstance(exc, AlertNotFoundError):
        return JSONResponse({"detail": str(exc)}, status_code=404)
    if isinstance(exc, InvalidAlertError):
        return JSONResponse({"detail": str(exc)}, status_code=400)
    if isinstance(exc, ServiceError):
        return JSONResponse({"detail": str(exc)}, status_code=500)
    return JSONResponse({"detail": f"{type(exc).__name__}: {exc}"}, status_code=500)


async def health(request: Request) -> JSONResponse:
    def _work():
        svc = get_service()
        return {
            "status": "ok",
            "agent": svc.get_agent_status(),
            "memory": svc.get_memory_status(include_reflection=False),
        }

    return JSONResponse(await asyncio.to_thread(_work))


async def dashboard_summary(request: Request) -> JSONResponse:
    try:
        return JSONResponse(await asyncio.to_thread(get_service().get_dashboard_summary))
    except Exception as exc:
        return _error_response(exc)


async def list_alerts(request: Request) -> JSONResponse:
    try:
        surface = request.query_params.get("surface") or None
        status = request.query_params.get("status") or None
        alerts = await asyncio.to_thread(get_service().list_alerts, surface=surface, status=status)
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
        alert = await asyncio.to_thread(get_service().get_alert, alert_id)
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


routes = [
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
    Route("/api/eval", get_eval_results, methods=["GET"]),
    Route("/api/eval/run", run_eval_endpoint, methods=["POST"]),
    Route("/api/settings", settings_status, methods=["GET"]),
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
