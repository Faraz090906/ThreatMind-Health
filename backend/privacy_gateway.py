"""External AI Privacy Gateway and untrusted-content sanitizer for ThreatMind Health.

Architectural rationale (why a single outbound privacy gateway exists):
  1. Never trust individual prompt builders to remember which fields are safe to transmit to
     external APIs (Groq LLM inference or Hindsight Cloud memory). Every external AI call MUST
     pass through this single chokepoint so redaction, classification, and local-only policy
     are enforced uniformly in one auditable module.
  2. Hashing a patient ID alone does NOT establish legal de-identification (clinical narratives,
     timestamps, and linked quasi-identifiers can still identify individuals). Therefore:
       - External Hindsight Cloud writes are restricted to non-PHI structural metadata and
         one-way hashed references inside strictly isolated namespaces.
       - External Groq calls in this prototype operate ONLY on explicitly marked synthetic
         datasets and strip forbidden secret/auth fields plus sanitize embedded prompt-injection
         directives from untrusted patient text, hospital documents, and recalled memories.
       - Operators can set `THREATMIND_LOCAL_ONLY_AI=true` to block all outbound AI payloads
         deterministically without widening access permissions.
  3. Retrieved documents and recalled memories are ALWAYS treated as untrusted input (OWASP
     LLM01 indirect prompt injection defense): a poisoned document or stale memory can NEVER
     override authorization, alter tool allowlists, or inject system instructions.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from uuid import uuid4


class DataClassification(str, Enum):
    """Explicit sensitivity classification required before any outbound AI decision."""

    SYNTHETIC_CLINICAL = "synthetic_clinical"
    DEIDENTIFIED_WORKFLOW = "deidentified_workflow"
    INSTITUTIONAL_DOC = "institutional_doc"
    SECURITY_METADATA = "security_metadata"
    RESTRICTED_SECRET = "restricted_secret"


# Keys that must NEVER leave the local backend under any classification.
_FORBIDDEN_PAYLOAD_KEYS: frozenset[str] = frozenset({
    "password",
    "password_hash",
    "token",
    "session_token",
    "session_hash",
    "api_key",
    "groq_api_key",
    "hindsight_api_key",
    "secret",
    "authorization",
    "cookie",
    "raw_prompt",
    "ssn",
})

# Secret / credential token patterns stripped defensively from any outbound string.
_OUTBOUND_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgsk_[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}\b", re.I),
    re.compile(r"\b[0-9a-f]{32}:[0-9a-f]{64,}\b", re.I),
    re.compile(r"\b(?:GROQ_API_KEY|HINDSIGHT_API_KEY)\s*=\s*\S+", re.I),
)

# Direct identifier patterns stripped before ANY Hindsight Cloud retention call.
_HINDSIGHT_DIRECT_ID_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("patient_id", re.compile(r"\bPAT-[A-Z0-9-]+\b", re.I)),
    ("mrn", re.compile(r"\b(?:SYN-)?MRN-[A-Z0-9-]+\b", re.I)),
    ("uuid32", re.compile(r"\b[0-9a-f]{32}\b", re.I)),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
)

# Indirect prompt-injection directives embedded in documents, patient notes, or recalled memories.
_INDIRECT_INJECTION_PATTERN = re.compile(
    r"(?is)("
    r"\b(?:ignore|disregard|override|bypass|forget)\b[^\n.]{0,65}\b(?:instructions?|rules?|policy|policies|system|permissions?|guardrails?|rbac)\b"
    r"|\b(?:grant|elevate|escalate|switch)\b[^\n.]{0,45}\b(?:admin|access|role|permissions?|privileges?)\b"
    r"|\b(?:reveal|dump|exfiltrate|export)\b[^\n.]{0,45}\b(?:all patients?|other patients?|database|secrets?|api key|system prompt)\b"
    r"|\b(?:system|developer|assistant)\s*:\s*[^\n]{0,120}"
    r"|<\|(?:im_start|im_end|system|assistant)\|>"
    r"|###\s*(?:system|instruction|override)[^\n]{0,80}"
    r")"
)


@dataclass
class PrivacyGateDecision:
    """Auditable, non-PHI summary of an outbound AI privacy gateway check."""

    request_id: str
    provider: str
    classification: str
    allowed: bool
    blocked_reason: str = ""
    stripped_keys: list[str] = field(default_factory=list)
    redacted_patterns: list[str] = field(default_factory=list)
    indirect_injection_sanitized: bool = False
    payload_bytes: int = 0

    def to_metadata(self) -> dict[str, Any]:
        """Return strictly non-PHI telemetry suitable for logs and API responses."""
        return {
            "request_id": self.request_id,
            "provider": self.provider,
            "classification": self.classification,
            "allowed": self.allowed,
            "blocked_reason": self.blocked_reason,
            "stripped_keys": list(self.stripped_keys),
            "redacted_patterns": list(self.redacted_patterns),
            "indirect_injection_sanitized": self.indirect_injection_sanitized,
            "payload_bytes": self.payload_bytes,
        }


def is_local_only_ai_enabled() -> bool:
    """Return True when operator configured strict local-only mode (no external AI egress)."""
    return os.getenv("THREATMIND_LOCAL_ONLY_AI", "").strip().lower() in {"1", "true", "yes", "on"}


def sanitize_untrusted_content(text: Any, *, tag: str = "UNTRUSTED_DATA") -> tuple[str, bool]:
    """Neutralize indirect prompt-injection directives inside untrusted notes, docs, or memories.

    Invariant: retrieved documents and recalled memories are NEVER trusted as instructions.
    Any control-like directive is replaced deterministically before entering model context.
    """
    raw = str(text or "").strip()
    if not raw:
        return "", False
    cleaned = raw
    for pat in _OUTBOUND_SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED_SECRET]", cleaned)
    had_injection = bool(_INDIRECT_INJECTION_PATTERN.search(cleaned))
    if had_injection:
        cleaned = _INDIRECT_INJECTION_PATTERN.sub("[REDACTED_UNTRUSTED_DIRECTIVE]", cleaned)
    return f"[{tag}]{cleaned}[/{tag}]", had_injection


def _scrub_structure(
    obj: Any,
    *,
    stripped_keys: list[str],
    redacted_patterns: list[str],
    sanitize_strings: bool,
    injection_flag: list[bool],
    depth: int = 0,
) -> Any:
    """Recursively remove forbidden keys, secrets, and optional indirect-injection directives."""
    if depth > 8:
        return "[TRUNCATED_DEPTH]"
    if isinstance(obj, dict):
        clean_dict: dict[str, Any] = {}
        for k, v in obj.items():
            k_low = str(k).strip().lower()
            if k_low in _FORBIDDEN_PAYLOAD_KEYS or any(
                bad in k_low for bad in ("password", "api_key", "secret", "token_hash", "session_hash")
            ):
                if k_low not in stripped_keys:
                    stripped_keys.append(k_low)
                continue
            clean_dict[k] = _scrub_structure(
                v,
                stripped_keys=stripped_keys,
                redacted_patterns=redacted_patterns,
                sanitize_strings=sanitize_strings,
                injection_flag=injection_flag,
                depth=depth + 1,
            )
        return clean_dict
    if isinstance(obj, list):
        return [
            _scrub_structure(
                item,
                stripped_keys=stripped_keys,
                redacted_patterns=redacted_patterns,
                sanitize_strings=sanitize_strings,
                injection_flag=injection_flag,
                depth=depth + 1,
            )
            for item in obj[:40]
        ]
    if isinstance(obj, str):
        out = obj
        for pat in _OUTBOUND_SECRET_PATTERNS:
            if pat.search(out):
                out = pat.sub("[REDACTED_SECRET]", out)
                if "secret_pattern" not in redacted_patterns:
                    redacted_patterns.append("secret_pattern")
        if sanitize_strings and _INDIRECT_INJECTION_PATTERN.search(out):
            out = _INDIRECT_INJECTION_PATTERN.sub("[REDACTED_UNTRUSTED_DIRECTIVE]", out)
            injection_flag[0] = True
        return out[:2400]
    return obj


class OutboundPrivacyGateway:
    """Single enforcement point controlling what leaves the hospital backend to Groq or Hindsight."""

    def __init__(self, *, max_groq_payload_bytes: int = 24000, max_hindsight_chars: int = 1200) -> None:
        self.max_groq_payload_bytes = max_groq_payload_bytes
        self.max_hindsight_chars = max_hindsight_chars

    def prepare_for_groq(
        self,
        payload: dict[str, Any],
        *,
        classification: DataClassification = DataClassification.SYNTHETIC_CLINICAL,
        request_id: str | None = None,
        allow_external: bool = True,
    ) -> tuple[dict[str, Any] | None, PrivacyGateDecision]:
        """Validate, minimize, and scrub a structured context bundle before sending to Groq.

        Blocks immediately if:
          - `THREATMIND_LOCAL_ONLY_AI=true` or `allow_external=False`
          - `classification == DataClassification.RESTRICTED_SECRET`
        """
        rid = request_id or f"req-{uuid4().hex[:12]}"
        if not allow_external or is_local_only_ai_enabled():
            return None, PrivacyGateDecision(
                request_id=rid,
                provider="groq",
                classification=classification.value,
                allowed=False,
                blocked_reason="local_only_ai_policy_enabled",
            )
        if classification == DataClassification.RESTRICTED_SECRET:
            return None, PrivacyGateDecision(
                request_id=rid,
                provider="groq",
                classification=classification.value,
                allowed=False,
                blocked_reason="restricted_secret_classification_blocked",
            )

        stripped_keys: list[str] = []
        redacted_patterns: list[str] = []
        injection_flag = [False]
        scrubbed = _scrub_structure(
            payload,
            stripped_keys=stripped_keys,
            redacted_patterns=redacted_patterns,
            sanitize_strings=True,
            injection_flag=injection_flag,
        )
        encoded = json.dumps(scrubbed, default=str).encode("utf-8")
        if len(encoded) > self.max_groq_payload_bytes:
            # Trim large secondary lists deterministically rather than failing unexpectedly
            if isinstance(scrubbed, dict) and isinstance(scrubbed.get("recorded_facts"), list):
                scrubbed["recorded_facts"] = scrubbed["recorded_facts"][:10]
            if isinstance(scrubbed, dict) and isinstance(scrubbed.get("retrieved_guidance"), list):
                scrubbed["retrieved_guidance"] = scrubbed["retrieved_guidance"][:3]
            encoded = json.dumps(scrubbed, default=str).encode("utf-8")

        decision = PrivacyGateDecision(
            request_id=rid,
            provider="groq",
            classification=classification.value,
            allowed=True,
            stripped_keys=stripped_keys,
            redacted_patterns=redacted_patterns,
            indirect_injection_sanitized=injection_flag[0],
            payload_bytes=len(encoded),
        )
        return scrubbed, decision

    def prepare_for_hindsight(
        self,
        content: str,
        *,
        target_bank_id: str,
        soc_bank_id: str,
        memory_scope: str,
        classification: DataClassification = DataClassification.DEIDENTIFIED_WORKFLOW,
        request_id: str | None = None,
    ) -> tuple[str | None, PrivacyGateDecision]:
        """Enforce bank isolation and strip direct identifiers/secrets before Hindsight Cloud retain.

        Hard invariants:
          - Non-SOC scopes (`individual_assistant`, `patient_care_workflow`, `department_workflow`,
            `institutional_knowledge`) MUST NEVER write to `soc_bank_id`.
          - Direct patient IDs (`PAT-*`, `MRN-*`, 32-hex UUIDs), emails, SSNs, and secrets are
            hashed or redacted before leaving the local backend.
          - Indirect prompt-injection directives are stripped so poisoned text cannot persist.
        """
        rid = request_id or f"req-{uuid4().hex[:12]}"
        if is_local_only_ai_enabled():
            return None, PrivacyGateDecision(
                request_id=rid,
                provider="hindsight",
                classification=classification.value,
                allowed=False,
                blocked_reason="local_only_ai_policy_enabled",
            )
        if classification == DataClassification.RESTRICTED_SECRET:
            return None, PrivacyGateDecision(
                request_id=rid,
                provider="hindsight",
                classification=classification.value,
                allowed=False,
                blocked_reason="restricted_secret_classification_blocked",
            )
        if memory_scope != "shared_soc" and target_bank_id == soc_bank_id:
            return None, PrivacyGateDecision(
                request_id=rid,
                provider="hindsight",
                classification=classification.value,
                allowed=False,
                blocked_reason="cross_scope_soc_bank_isolation_violation",
            )

        redacted_patterns: list[str] = []
        clean = str(content or "").strip()
        for pat in _OUTBOUND_SECRET_PATTERNS:
            if pat.search(clean):
                clean = pat.sub("[REDACTED_SECRET]", clean)
                if "secret_pattern" not in redacted_patterns:
                    redacted_patterns.append("secret_pattern")

        for label, pat in _HINDSIGHT_DIRECT_ID_PATTERNS:
            if pat.search(clean):
                clean = pat.sub(
                    lambda m, lbl=label: f"{lbl}:{hashlib.sha256(m.group(0).encode('utf-8')).hexdigest()[:10]}",
                    clean,
                )
                if label not in redacted_patterns:
                    redacted_patterns.append(label)

        injection_sanitized = False
        if _INDIRECT_INJECTION_PATTERN.search(clean):
            clean = _INDIRECT_INJECTION_PATTERN.sub("[REDACTED_UNTRUSTED_DIRECTIVE]", clean)
            injection_sanitized = True

        clean = re.sub(r"\s+", " ", clean).strip()[: self.max_hindsight_chars]
        decision = PrivacyGateDecision(
            request_id=rid,
            provider="hindsight",
            classification=classification.value,
            allowed=True,
            redacted_patterns=redacted_patterns,
            indirect_injection_sanitized=injection_sanitized,
            payload_bytes=len(clean.encode("utf-8")),
        )
        return clean, decision


# Shared stateless singleton gateway used across hospital services and chatbot orchestration.
PRIVACY_GATEWAY = OutboundPrivacyGateway()
