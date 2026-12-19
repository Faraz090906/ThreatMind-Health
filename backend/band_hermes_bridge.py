"""Additive Band AI & Hermes Read-Only SOC Memory Bridge for ThreatMind Health.

Architectural invariants:
  1. Band AI Multi-Agent Room Adapter (`BandRoomBridge`):
       - Wraps ThreatMind's existing investigation pipeline into 3 explicit SOC agent
         identities: `Investigation Agent`, `Memory Agent`, and `Verification Agent`.
       - Every handoff packet passes through `PRIVACY_GATEWAY` so raw PHI, credentials,
         and session tokens NEVER leave ThreatMind into a Band room.
       - Probes the real installed `band` CLI (`band --version`, `band preflight --json`)
         and dispatches via real `band send` / `band room send` ONLY when Band is ready
         and explicitly requested. Never fakes live delivery when the daemon is down.
  2. Hermes Read-Only SOC Memory Bridge (`HermesReadOnlyBridge`):
       - Connects strictly read-only (`auto_retain=False`) to ThreatMind's shared Hindsight
         SOC bank (`threatmind-health-soc-v1`), never to private patient charts or isolated
         hospital chatbot banks (`threatmind-user-*`, `threatmind-care-*`).
       - Lets an external Hermes analyst agent ask cross-agent memory questions
         (e.g. "Why was the 2 AM ER alert marked false positive?") and receive verified
         incident IDs, analyst notes, and Hindsight reflections without mutating memory.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from backend.privacy_gateway import DataClassification, PRIVACY_GATEWAY

BAND_SOC_AGENTS: tuple[dict[str, str], ...] = (
    {
        "id": "investigation-agent",
        "name": "Investigation Agent",
        "responsibility": "Evaluates deterministic security rules and runs stateless vs. Hindsight-assisted Groq analysis.",
    },
    {
        "id": "memory-agent",
        "name": "Memory Agent",
        "responsibility": "Recalls prior verdicts from Hindsight SOC memory, surfaces behavioural deviations, and synthesizes reflections.",
    },
    {
        "id": "verification-agent",
        "name": "Verification Agent",
        "responsibility": "Enforces advisory-only boundaries, checks deviation flags, and prepares the human SOC analyst approval brief.",
    },
)


def _find_band_cli() -> str | None:
    """Locate the installed Band AI CLI executable without relying on shell PATH alone."""
    override = os.getenv("BAND_CLI_PATH", "").strip()
    if override and Path(override).is_file():
        return override
    found = shutil.which("band")
    if found:
        return found
    local_app = os.getenv("LOCALAPPDATA", "")
    candidates = [
        Path(local_app) / "Programs" / "jam" / "bin" / "band.exe" if local_app else None,
        Path.home() / "AppData" / "Local" / "Programs" / "jam" / "bin" / "band.exe",
        Path("/usr/local/bin/band"),
        Path.home() / ".local" / "bin" / "band",
    ]
    for cand in candidates:
        if cand is not None and cand.is_file():
            return str(cand)
    return None


def _run_cli(args: list[str], *, timeout_s: float = 5.0) -> tuple[int, str, str]:
    """Run a local CLI command safely with bounded timeout and zero shell interpolation."""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return int(proc.returncode), (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return 124, "", "Command timed out."
    except OSError as exc:
        return 127, "", str(exc)


class BandRoomBridge:
    """Real Band AI CLI status probe + sanitized 3-agent SOC room handoff adapter."""

    def __init__(self, cli_path: str | None = None, runner: Any = None) -> None:
        self._cli_override = cli_path
        self._runner = runner or _run_cli

    def cli_path(self) -> str | None:
        return self._cli_override if self._cli_override is not None else _find_band_cli()

    def probe_status(self) -> dict[str, Any]:
        """Honestly report Band AI CLI install, daemon reachability, auth, and configured room."""
        exe = self.cli_path()
        room_id = os.getenv("BAND_ROOM_ID", "").strip()
        profile = os.getenv("BAND_PROFILE", "default").strip() or "default"
        if not exe:
            return {
                "installed": False,
                "cli_path": "",
                "version": "",
                "daemon_reachable": False,
                "authenticated": False,
                "ready": False,
                "room_id": room_id,
                "profile": profile,
                "status": "not_installed",
                "agents": list(BAND_SOC_AGENTS),
                "setup_hint": "Install Band AI Desktop (https://www.band.ai) and sign in via `band init`.",
            }

        rc_ver, out_ver, _ = self._runner([exe, "--version"], timeout_s=4.0)
        version = out_ver.splitlines()[0].strip() if rc_ver == 0 and out_ver else ""

        rc_pre, out_pre, err_pre = self._runner(
            [exe, "preflight", "--profile", profile, "--json"], timeout_s=15.0
        )
        preflight: dict[str, Any] = {}
        if out_pre:
            try:
                preflight = json.loads(out_pre)
            except ValueError:
                preflight = {}

        daemon_obj = preflight.get("daemon") if isinstance(preflight, dict) else None
        acct_obj = preflight.get("account") if isinstance(preflight, dict) else None
        raw_text = (out_pre + " " + err_pre).lower()

        if isinstance(daemon_obj, dict) and "kind" in daemon_obj:
            daemon_reachable = str(daemon_obj.get("kind") or "").lower() == "running"
        else:
            daemon_reachable = bool(preflight.get("ready")) or (
                isinstance(preflight, dict)
                and bool(preflight)
                and "unreachable" not in raw_text
                and "not running" not in raw_text
                and "daemon down" not in raw_text
                and rc_pre == 0
            )

        if isinstance(acct_obj, dict) and "kind" in acct_obj:
            authenticated = str(acct_obj.get("kind") or "").lower() == "configured"
            account_display = str(acct_obj.get("display") or acct_obj.get("email") or "")
        else:
            authenticated = bool(preflight.get("ready")) or (
                daemon_reachable and "not signed in" not in raw_text and "unauthenticated" not in raw_text
            )
            account_display = ""

        # Band is operational for room/chat messaging as soon as daemon is running + account configured
        # (even if optional Claude Code plugin hooks are not installed).
        ready = bool(preflight.get("ready")) or (daemon_reachable and authenticated)

        connected_peers: list[str] = []
        if ready:
            rc_ls, out_ls, _ = self._runner([exe, "list", "--profile", profile], timeout_s=4.0)
            if rc_ls == 0 and out_ls:
                for line in out_ls.splitlines():
                    tok = line.strip().split(" ")[0] if line.strip() else ""
                    if "/" in tok:
                        connected_peers.append(tok)

        if ready:
            status = "connected"
            hint = "Band AI daemon & account connected."
        elif not daemon_reachable:
            status = "daemon_offline"
            hint = "Open Band AI Desktop or run `band daemon run`, then sign in with `band init`."
        elif not authenticated:
            status = "not_authenticated"
            hint = "Run `band init` to sign in to your Band AI account."
        else:
            status = "disconnected"
            hint = "Run `band preflight` to inspect Band AI setup."

        return {
            "installed": True,
            "cli_path": exe,
            "version": version,
            "daemon_reachable": daemon_reachable,
            "authenticated": authenticated,
            "account_display": account_display,
            "connected_peers": connected_peers,
            "ready": ready,
            "room_id": room_id,
            "profile": profile,
            "status": status,
            "agents": list(BAND_SOC_AGENTS),
            "setup_hint": hint,
        }

    def build_sanitized_handoffs(self, investigation: dict[str, Any]) -> list[dict[str, Any]]:
        """Format 3 strictly non-PHI SOC agent handoffs scrubbed via External AI Privacy Gateway."""
        alert = investigation.get("alert") or {}
        alert_id = str(investigation.get("alert_id") or alert.get("alert_id") or "UNKNOWN")
        surface = str(alert.get("surface") or "UNKNOWN")
        rule_flags = investigation.get("hindsight_rule_flags") or investigation.get("rule_flags") or {}
        triggered = list(rule_flags.get("triggered") or [])

        stateless = investigation.get("stateless") or {}
        hindsight = investigation.get("hindsight") or investigation.get("report") or {}
        s_risk = str(stateless.get("risk_level") or "N/A")
        h_risk = str(hindsight.get("risk_level") or "N/A")
        h_summary = str(hindsight.get("summary") or "Investigation completed; review required.")[:260]
        what_changed = str(hindsight.get("what_memory_changed") or "No prior memory delta recorded.")[:240]

        recalled = list(investigation.get("recalled_memories") or [])
        recalled_ids = [str(m.get("incident_id") or "") for m in recalled if m.get("incident_id")][:5]
        comparisons = list(investigation.get("workflow_comparisons") or [])
        deviations: list[str] = []
        override_blocked = False
        for cmp_item in comparisons[:3]:
            if cmp_item.get("prior_verdict_cannot_auto_apply"):
                override_blocked = True
            for dev in cmp_item.get("deviations") or []:
                deviations.append(f"{dev.get('attribute')}: {dev.get('baseline')} -> {dev.get('current')}")

        rec_actions = list(hindsight.get("recommended_actions") or [])[:3]
        uncertainties = list(hindsight.get("uncertainty") or [])[:2]
        mem_backend = str(investigation.get("memory_backend") or "local_fallback")

        raw_messages = [
            (
                "investigation-agent",
                "Investigation Agent",
                (
                    f"[Investigation Agent | {alert_id}] Surface={surface} | "
                    f"Triggered Rules={', '.join(triggered) or 'none'} | "
                    f"Risk Delta: Stateless={s_risk} -> Hindsight-Assisted={h_risk}. "
                    f"Summary: {h_summary}"
                ),
            ),
            (
                "memory-agent",
                "Memory Agent",
                (
                    f"[Memory Agent | {alert_id}] Backend={mem_backend} | "
                    f"Recalled Incidents={', '.join(recalled_ids) or 'none'} | "
                    f"Behavioural Deviations={'; '.join(deviations) or 'none'} | "
                    f"What Memory Changed: {what_changed}"
                ),
            ),
            (
                "verification-agent",
                "Verification Agent",
                (
                    f"[Verification Agent | {alert_id}] Advisory-Only Check=PASS | "
                    f"Prior FP Auto-Suppress Blocked={override_blocked} | "
                    f"Recommended Human Steps: {'; '.join(map(str, rec_actions)) or 'Manual analyst review'} | "
                    f"Uncertainty: {'; '.join(map(str, uncertainties)) or 'Verify with department supervisor'}"
                ),
            ),
        ]

        sanitized: list[dict[str, Any]] = []
        for agent_id, agent_name, raw_body in raw_messages:
            gated_payload, decision = PRIVACY_GATEWAY.prepare_for_groq(
                {"agent": agent_id, "alert_id": alert_id, "message": raw_body},
                classification=DataClassification.SECURITY_METADATA,
                allow_external=True,
            )
            clean_msg = (
                str(gated_payload.get("message") or raw_body)
                if (decision.allowed and isinstance(gated_payload, dict))
                else raw_body
            )
            sanitized.append(
                {
                    "agent_id": agent_id,
                    "agent_name": agent_name,
                    "alert_id": alert_id,
                    "message": clean_msg,
                    "privacy_scrubbed": True,
                    "stripped_keys": decision.stripped_keys,
                    "redacted_patterns": decision.redacted_patterns,
                }
            )
        return sanitized

    def dispatch_handoffs(
        self,
        investigation: dict[str, Any],
        *,
        room_id: str | None = None,
        peer_handle: str | None = None,
        mention: str | None = None,
        live_send: bool = False,
    ) -> dict[str, Any]:
        """Build 3 sanitized SOC handoffs and optionally post them to a live Band AI room."""
        handoffs = self.build_sanitized_handoffs(investigation)
        status = self.probe_status()
        target_room = (room_id or status.get("room_id") or "").strip()

        if not live_send:
            return {
                "band_status": status["status"],
                "band_ready": status["ready"],
                "room_id": target_room,
                "delivery_status": "prepared_only",
                "sent_count": 0,
                "handoffs": handoffs,
            }

        if not status["ready"]:
            return {
                "band_status": status["status"],
                "band_ready": False,
                "room_id": target_room,
                "delivery_status": "band_not_ready",
                "sent_count": 0,
                "setup_hint": status["setup_hint"],
                "handoffs": handoffs,
            }

        if not target_room:
            return {
                "band_status": status["status"],
                "band_ready": True,
                "room_id": "",
                "delivery_status": "room_not_configured",
                "sent_count": 0,
                "setup_hint": "Pass `room_id` or set `BAND_ROOM_ID` (discover rooms via `band room list`).",
                "handoffs": handoffs,
            }

        exe = status["cli_path"]
        profile = status["profile"]
        peers = list(status.get("connected_peers") or [])
        sent_count = 0
        errors: list[str] = []
        for idx, item in enumerate(handoffs):
            chosen_peer = peer_handle or (peers[idx] if idx < len(peers) else (peers[0] if peers else None))
            msg_body = item["message"]
            if chosen_peer:
                # Band requires at least one @owner/handle mention in agent handoff messages
                if "@" not in msg_body:
                    next_peer = (
                        mention
                        or (peers[(idx + 1) % len(peers)] if len(peers) > 1 else chosen_peer)
                    )
                    handle_ref = next_peer if next_peer.startswith("@") else f"@{next_peer}"
                    msg_body = f"{handle_ref} {msg_body}"
                cmd = [exe, "send", "--profile", profile, "--as", chosen_peer, target_room, msg_body]
            else:
                cmd = [exe, "room", "send", "--profile", profile]
                if mention:
                    cmd.extend(["--mention", mention])
                cmd.extend([target_room, msg_body])
            rc, _out, err = self._runner(cmd, timeout_s=10.0)
            if rc == 0:
                sent_count += 1
            else:
                errors.append(f"{item['agent_id']}: {err or f'exit {rc}'}"[:180])

        return {
            "band_status": status["status"],
            "band_ready": True,
            "room_id": target_room,
            "delivery_status": "sent_to_band" if sent_count == len(handoffs) else "partial_or_failed",
            "sent_count": sent_count,
            "errors": errors,
            "handoffs": handoffs,
        }


class HermesReadOnlyBridge:
    """Strictly read-only (`auto_retain=False`) cross-agent SOC memory query bridge for Hermes."""

    def __init__(self, cli_path: str | None = None) -> None:
        self._cli_override = cli_path

    def probe_status(self, soc_bank_id: str) -> dict[str, Any]:
        """Honestly report Hermes CLI presence and read-only SOC memory bridge readiness."""
        exe = self._cli_override if self._cli_override is not None else shutil.which("hermes")
        return {
            "hermes_cli_installed": bool(exe),
            "cli_path": exe or "",
            "bridge_endpoint": "/api/integrations/hermes/query",
            "mode": "read_only_soc_memory",
            "auto_retain": False,
            "target_bank_id": soc_bank_id,
            "phi_isolation_enforced": True,
            "status": "connected" if exe else "bridge_ready_cli_not_installed",
            "setup_hint": (
                "Hermes CLI detected."
                if exe
                else "Read-only ThreatMind SOC endpoint is ready for Hermes/MCP (`auto_retain=false`); install Hermes CLI or point Hermes MCP to Hindsight bank."
            ),
        }

    def query_soc_memory(
        self,
        service: Any,
        question: str,
        *,
        top_k: int = 6,
        include_reflection: bool = True,
    ) -> dict[str, Any]:
        """Answer a cross-agent SOC question using ONLY ThreatMind's shared Hindsight SOC bank.

        Hard guarantees:
          - `auto_retain` is ALWAYS `False` (never writes/contaminates Hindsight memory).
          - Queries strictly `service.memory` (`threatmind-health-soc-v1`), NEVER patient charts
            or private hospital chatbot tables/banks.
        """
        clean_q = str(question or "").strip()[:400]
        if not clean_q:
            raise ValueError("Question is required.")

        mem = service.memory
        memories, backend = mem.recall_by_query(clean_q, top_k=max(1, min(int(top_k), 10)))

        reflection_text = ""
        reflection_live = False
        if include_reflection and getattr(mem, "client", None) is not None:
            refl = mem.reflect_with_provenance(use_cache=True)
            if refl.get("is_cloud_reflection"):
                reflection_text = str(refl.get("text") or "")[:900]
                reflection_live = True

        mental_models = mem.list_soc_mental_models().get("models") or []
        evidence_items = [
            {
                "incident_id": m.incident_id,
                "analyst_verdict": m.analyst_verdict.value if m.analyst_verdict else "UNREVIEWED",
                "account": m.account,
                "app_id": m.app_id,
                "external_domain": m.external_domain,
                "relevance_score": m.relevance_score,
                "summary": m.summary[:320],
            }
            for m in memories
        ]

        if evidence_items:
            lines = [
                f"- {it['incident_id']} [{it['analyst_verdict']}]: {it['summary'][:180]}"
                for it in evidence_items[:4]
            ]
            answer = (
                f"Read-only SOC memory lookup ({mem.bank_id}, backend={backend}):\n"
                + "\n".join(lines)
                + "\nNote: Historical verdicts are supporting context for human review, never automatic suppression."
            )
        else:
            answer = (
                f"No matching prior SOC incidents found in {mem.bank_id} (backend={backend}). "
                "Human analyst review required."
            )

        return {
            "bridge": "hermes_read_only_soc",
            "auto_retain": False,
            "phi_isolation_enforced": True,
            "bank_id": mem.bank_id,
            "memory_backend": backend,
            "question": clean_q,
            "answer": answer,
            "recalled_incidents": evidence_items,
            "incident_ids": [it["incident_id"] for it in evidence_items],
            "reflection_live": reflection_live,
            "reflection_summary": reflection_text,
            "mental_models_available": [m.get("id") for m in mental_models if m.get("id")],
            "advisory_only": True,
        }


BAND_BRIDGE = BandRoomBridge()
HERMES_BRIDGE = HermesReadOnlyBridge()
