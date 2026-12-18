"""ThreatMind Health backend package.

Module map:
  - schemas.py          : Shared Pydantic models for SOC alerts, rules, investigations, and verdicts.
  - storage.py          : Thread-safe SQLite persistence for ThreatMind SOC state.
  - rules.py            : Fast deterministic security checks across all four hospital surfaces.
  - service.py          : Central SOC orchestration (rules + Hindsight memory + Groq dual investigator).
  - hospital_service.py : Relational hospital DB, authentication, RBAC/ownership, FHIR, IAM, exports, response, audit.
  - hospital_chat.py    : Controlled Groq hospital chatbot (patient, assigned clinician, and guideline scopes).
  - hospital_runtime.py : Factory wiring HospitalService + ThreatMindService and reproducible synthetic seeding.
  - hospital_schemas.py : Strict Pydantic HTTP request contracts for `/api/hospital/*` endpoints.
  - api.py              : Starlette ASGI HTTP server exposing SOC (`/api/*`) and Hospital (`/api/hospital/*`) APIs.
"""
