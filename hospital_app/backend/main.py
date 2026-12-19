"""Standalone MetroHealth Hospital Portal Server (port 8001).

Directly reuses the hospital backend modules from `hospital_app/backend/`:
  - hospital_service.py (Auth, scrypt, 11-role RBAC, EHR/FHIR, exports, isolated Hindsight banks, outbox)
  - hospital_chat.py    (Role-aware controlled Groq clinical chatbot with Hindsight recall/reflect/knowledge)
  - hospital_runtime.py (DB bootstrap & synthetic demo seeding)
  - hospital_schemas.py (Strict Pydantic request/response contracts)
  - hospital_tools.py   (Role-gated Groq tool registry & zero-trust dispatcher)
  - workflow_engine.py  (Deterministic 11-role workflow prerequisite & provenance engine)

Runs as a completely separate web server on http://127.0.0.1:8001 while sharing
`data/threatmind.db` with ThreatMind Health SOC (http://127.0.0.1:8000) so all
EHR_DB, IAM, OUTBOUND_API, and CHATBOT_AI events appear immediately in SOC.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List
from urllib import request as urlrequest

from dotenv import load_dotenv
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

load_dotenv(ROOT / ".env", override=True)

# Reuse exact hospital handlers from backend/api.py (backed by backend/hospital_*.py)
import backend.api as tm_api  # noqa: E402
from hospital_app.backend.hospital_runtime import create_hospital_backend  # noqa: E402
from backend.service import ThreatMindService  # noqa: E402
from backend.storage import DEFAULT_DB_PATH  # noqa: E402

HOSPITAL_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = HOSPITAL_DIR / "frontend"
THREATMIND_BASE_URL = os.getenv("THREATMIND_API_URL", "http://127.0.0.1:8000").rstrip("/")


def _ensure_shared_services() -> None:
    """Bind the hospital server to the shared SQLite DB for live SOC event sync."""
    if tm_api._service is None:
        tm_api._service = ThreatMindService(db_path=str(DEFAULT_DB_PATH))
    if tm_api._hospital is None:
        tm_api._hospital = create_hospital_backend(
            db_path=str(DEFAULT_DB_PATH),
            soc=tm_api._service,
        )


def _check_threatmind_online() -> Dict[str, Any]:
    url = f"{THREATMIND_BASE_URL}/api/health"
    try:
        with urlrequest.urlopen(url, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return {"online": True, "url": THREATMIND_BASE_URL, "status": data.get("status", "ok")}
    except Exception as exc:
        return {"online": False, "url": THREATMIND_BASE_URL, "error": str(exc)}


async def hospital_server_status(request: Request) -> JSONResponse:
    """Health & setup status for the standalone Hospital Portal frontend."""
    def _work() -> Dict[str, Any]:
        _ensure_shared_services()
        hosp = tm_api.get_hospital_service()
        account_count = 0
        try:
            conn = getattr(hosp, "_db", None) or getattr(hosp, "_conn", None)
            row = conn.execute("SELECT COUNT(*) FROM hospital_accounts").fetchone() if conn is not None else None
            account_count = int(row[0]) if row else 0
        except Exception:
            account_count = 0
        tm = _check_threatmind_online()
        return {
            "app": "MetroHealth Clinical Portal",
            "port": 8001,
            "seeded": account_count > 0,
            "account_count": account_count,
            "db_path": str(DEFAULT_DB_PATH),
            "groq_configured": bool(tm_api.get_service().agent.client is not None),
            "groq_model": os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
            "threatmind": tm,
        }

    return JSONResponse(await asyncio.to_thread(_work))


# Collect all /api/hospital/* routes from backend/api.py directly (zero duplication)
hospital_routes: List[Route] = [
    r for r in tm_api.routes
    if isinstance(r, Route) and r.path.startswith("/api/hospital/")
]

routes = [
    Route("/api/hospital/status", hospital_server_status, methods=["GET"]),
    *hospital_routes,
]

if FRONTEND_DIR.exists():
    routes.append(Mount("/", app=StaticFiles(directory=str(FRONTEND_DIR), html=True), name="hospital_frontend"))

app = Starlette(routes=routes)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
