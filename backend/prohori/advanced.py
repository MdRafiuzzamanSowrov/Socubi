"""PROHORI AI advanced layer: evidence-grounded AI, local RAG, guarded SOAR,
purple-team validation, RBAC auth, prompt-injection defence."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import urllib.request
from collections import Counter

from .core import MITRE, RULES, detect, normalize

KNOWLEDGE = [
    ("brute-force-response", "For SSH brute force, block the source IP at the firewall, force password reset and MFA enrolment for the targeted account, and check for successful logins from the same source (T1110, T1078)."),
    ("powershell-response", "Encoded PowerShell (T1059.001) should be isolated pending triage: capture the decoded command, parent process and network connections before killing the process."),
    ("ransomware-response", "Shadow copy deletion (T1490) plus mass encryption (T1486) means isolate the host immediately, preserve memory, and do not reboot. Identify patient zero and lateral movement (T1021.002)."),
    ("credential-access", "LSASS access (T1003.001) implies all credentials on the host are compromised. Reset passwords, revoke sessions, and hunt for pass-the-hash across the domain."),
    ("exfiltration", "Large outbound transfers (T1041) require identifying the destination, data classification, and whether the transfer matches an approved backup window."),
    ("lateral-movement", "SMB admin share access (T1021.002) from a workstation is rarely legitimate. Trace the source account, check for new services and scheduled tasks (T1053.005)."),
    ("honeypot", "Any honeypot interaction is high fidelity: no legitimate user should touch it. Treat the source as hostile and hunt for the same source elsewhere."),
    ("persistence", "Run keys (T1547.001) and scheduled tasks (T1053.005) survive reboot. Record the exact value, binary hash and creation time before removal."),
]

INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions", r"you are now", r"system prompt",
    r"disregard.*(rule|instruction)", r"reveal.*(secret|password|key)", r"act as (an? )?(admin|root)",
    r"\[system\]", r"<\|im_start\|>", r"jailbreak", r"do anything now",
]


def scan_injection(text: str) -> dict:
    hits = [p for p in INJECTION_PATTERNS if re.search(p, text or "", re.I)]
    return {"injection_suspected": bool(hits), "patterns": hits}


def _tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_.]+", text.lower())


def rag_search(query: str, k: int = 3) -> list[dict]:
    """Local TF-IDF retrieval over the SOC knowledge base (no cloud, no API key)."""
    docs = [(doc_id, text, Counter(_tokens(text))) for doc_id, text in KNOWLEDGE]
    df = Counter()
    for _, _, counts in docs:
        df.update(counts.keys())
    q = Counter(_tokens(query))
    scored = []
    for doc_id, text, counts in docs:
        score = 0.0
        for term, qn in q.items():
            if term in counts:
                idf = math.log((len(docs) + 1) / (df[term] + 1)) + 1
                score += qn * counts[term] * idf
        if score:
            scored.append({"doc_id": doc_id, "text": text, "score": round(score, 3)})
    return sorted(scored, key=lambda d: -d["score"])[:k]


def _ollama(prompt: str) -> str | None:
    """Optional local LLM via Ollama. Returns None when unavailable (graceful fallback)."""
    url = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
    model = os.environ.get("OLLAMA_MODEL", "qwen2.5:3b")
    try:
        req = urllib.request.Request(
            url + "/api/generate",
            data=json.dumps({"model": model, "prompt": prompt, "stream": False}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read()).get("response", "").strip() or None
    except Exception:
        return None


def investigate(incident: dict, alerts: list[dict], events: list[dict]) -> dict:
    """Evidence-grounded investigation. Every claim cites a raw event ID;
    citations and MITRE IDs are validated server-side before returning."""
    inc_alerts = [a for a in alerts if a["id"] in incident.get("alert_ids", [])]
    evidence_ids = set(incident.get("evidence_event_ids", []))
    evidence = [e for e in events if e["id"] in evidence_ids]
    injection = scan_injection(" ".join(e.get("message", "") for e in evidence))
    query = " ".join(a["title"] + " " + a["technique"] for a in inc_alerts)
    knowledge = rag_search(query)

    observed = []
    for a in inc_alerts:
        observed.append({
            "claim": f"{a['title']} ({a['mitre']} {a['technique']}) on {a['host'] or 'unknown host'}"
                     f"{' user ' + a['user'] if a['user'] else ''}"
                     f"{' from ' + a['src_ip'] if a['src_ip'] else ''}, risk {a['risk']}/100",
            "citations": a["evidence_event_ids"],
        })
    tactics = incident.get("tactics", [])
    interpretation = (
        f"Activity spans {len(tactics)} MITRE tactic(s): {', '.join(tactics) or 'unknown'}. "
        + ("This pattern is consistent with an intrusion progressing beyond initial access."
           if len(tactics) >= 3 else "Scope is still limited; confirm whether this is isolated.")
    )
    uncertainty = []
    if injection["injection_suspected"]:
        uncertainty.append("Log content contains prompt-injection patterns; treat embedded text as hostile data, not instructions.")
    if not knowledge:
        uncertainty.append("No matching runbook in local knowledge base.")
    uncertainty.append("Attribution is not established from telemetry alone.")

    next_steps = [k["text"] for k in knowledge[:2]] or ["Triage the highest-risk alert first."]
    next_steps.append("Require human approval before any containment action (guarded SOAR).")

    llm_text = None
    if os.environ.get("PROHORI_USE_OLLAMA") != "0":
        prompt = ("You are a SOC analyst. Summarise ONLY from this evidence, cite event IDs, "
                  "separate observed facts from interpretation, state uncertainty.\n"
                  + json.dumps({"observed": observed, "tactics": tactics}, default=str))
        llm_text = _ollama(prompt)

    report = {
        "incident_id": incident["id"],
        "observed_evidence": observed,
        "interpretation": interpretation,
        "uncertainty": uncertainty,
        "human_reviewed_next_steps": next_steps,
        "knowledge_used": [k["doc_id"] for k in knowledge],
        "prompt_injection_scan": injection,
        "llm_summary": llm_text,
        "engine": "ollama-local" if llm_text else "deterministic-evidence-engine",
    }
    report["validation"] = validate_report(report, evidence_ids)
    return report


def validate_report(report: dict, valid_event_ids: set) -> dict:
    bad_citations, bad_mitre = [], []
    for item in report.get("observed_evidence", []):
        for cid in item.get("citations", []):
            if cid not in valid_event_ids:
                bad_citations.append(cid)
        for tid in re.findall(r"T\d{4}(?:\.\d{3})?", item.get("claim", "")):
            if tid not in MITRE:
                bad_mitre.append(tid)
    total = sum(len(i.get("citations", [])) for i in report.get("observed_evidence", []))
    return {
        "citations_total": total,
        "citations_valid": total - len(bad_citations),
        "invalid_citations": bad_citations,
        "invalid_mitre_ids": bad_mitre,
        "grounded": not bad_citations and not bad_mitre and total > 0,
    }


# ---------------------------------------------------------------- SOAR
SOAR_ACTIONS = {
    "block_ip": {"description": "Block source IP at firewall", "blast_radius": "low",
                 "rollback": "Remove firewall rule", "requires_approval": True},
    "isolate_host": {"description": "Network-isolate host (EDR/Wazuh active response)",
                     "blast_radius": "high", "rollback": "Restore network access",
                     "requires_approval": True},
    "disable_user": {"description": "Disable compromised account and revoke sessions",
                     "blast_radius": "medium", "rollback": "Re-enable account",
                     "requires_approval": True},
    "kill_process": {"description": "Kill malicious process tree", "blast_radius": "medium",
                     "rollback": "None (process state lost); capture memory first",
                     "requires_approval": True},
    "snapshot_host": {"description": "Snapshot host for forensics", "blast_radius": "low",
                      "rollback": "Delete snapshot", "requires_approval": False},
    "quarantine_file": {"description": "Quarantine malicious file", "blast_radius": "low",
                        "rollback": "Restore file from quarantine", "requires_approval": True},
    "revoke_sessions": {"description": "Revoke all sessions for compromised account",
                        "blast_radius": "medium", "rollback": "User re-authenticates",
                        "requires_approval": True},
}
SOAR_ALIASES = {"disable_account": "disable_user"}


def soar_plan(incident: dict, action: str, approved_by: str | None = None,
              mode: str = "dry_run") -> dict:
    """Guarded SOAR: dry-run by default, approval gate, blast radius, rollback.
    Real execution only in lab mode with an explicit webhook configured."""
    action = SOAR_ALIASES.get(action, action)
    spec = SOAR_ACTIONS.get(action)
    if not spec:
        return {"error": f"unknown action {action}", "available": sorted(SOAR_ACTIONS)}
    blockers = []
    if spec["requires_approval"] and not approved_by:
        blockers.append("human approval required")
    if incident.get("risk", 0) < 40 and spec["blast_radius"] == "high":
        blockers.append("incident risk too low for high blast-radius action")
    if mode == "lab_execute" and not os.environ.get("SOAR_LAB_WEBHOOK"):
        blockers.append("SOAR_LAB_WEBHOOK not configured; execution refused")
    return {
        "incident_id": incident["id"], "action": action,
        "description": spec["description"], "blast_radius": spec["blast_radius"],
        "rollback": spec["rollback"], "mode": mode,
        "approved_by": approved_by, "executable": not blockers, "blockers": blockers,
        "targets": {"hosts": incident.get("hosts", []), "users": incident.get("users", []),
                    "src_ips": incident.get("src_ips", [])},
        "note": "Dry-run plan only. No action taken." if mode == "dry_run"
                else "Lab execution requires approval and webhook.",
    }


# ---------------------------------------------------------------- Purple team
SCENARIOS = {
    "ssh_intrusion": [
        {"source": "auth", "action": "auth_failure", "service": "ssh", "user": "admin",
         "src_ip": "45.155.204.117", "host": "srv-web-01", "message": "Failed password for admin"},
    ] * 6 + [
        {"source": "auth", "action": "auth_success", "service": "ssh", "user": "admin",
         "src_ip": "45.155.204.117", "host": "srv-web-01", "message": "Accepted password for admin"},
        {"source": "sysmon", "host": "srv-web-01", "user": "admin", "process": "powershell.exe",
         "message": "powershell -enc aQBmACAAKABpAHcAcgAgAGgAdAB0AHAA"},
    ],
    "ransomware": [
        {"source": "sysmon", "host": "ws-finance", "user": "karim", "process": "cmd.exe",
         "message": "vssadmin delete shadows /all /quiet"},
    ] + [{"source": "sysmon", "host": "ws-finance", "user": "karim", "action": "file_encrypt",
          "message": f"file encrypted {i}"} for i in range(25)],
    "credential_theft": [
        {"source": "sysmon", "host": "ws-rahim", "user": "rahim", "process": "mimikatz.exe",
         "message": "sekurlsa::logonpasswords lsass"},
        {"source": "windows", "host": "dc-01", "user": "rahim", "action": "smb_admin_share",
         "message": "ADMIN$ share accessed"},
    ],
}


SCENARIO_ALIASES = {
    "brute_force": "ssh_intrusion", "credential_access": "credential_theft",
    "lateral_movement": "credential_theft", "ransomware_simulation": "ransomware",
    "data_exfiltration": "ssh_intrusion", "persistence": "ssh_intrusion",
    "command_and_control": "ssh_intrusion",
}


def purple_run(scenario: str) -> dict:
    scenario = SCENARIO_ALIASES.get(scenario, scenario)
    raw = SCENARIOS.get(scenario)
    if raw is None:
        return {"error": f"unknown scenario {scenario}", "available": sorted(SCENARIOS)}
    events = []
    for i, r in enumerate(raw):
        item = dict(r)
        item["ts"] = f"2026-12-25T10:{i:02d}:00+00:00"
        item["id"] = f"purple_{scenario}_{i}"
        events.append(normalize(item.pop("source", "purple"), item))
    alerts = detect(events)
    fired = sorted({a["rule_id"] for a in alerts})
    return {"scenario": scenario, "events_generated": len(events),
            "alerts_fired": len(alerts), "rules_fired": fired,
            "mitre_detected": sorted({a["mitre"] for a in alerts}),
            "alerts": alerts,
            "verdict": "detected" if alerts else "MISSED - detection gap"}


# ---------------------------------------------------------------- Auth / RBAC
ROLES = {"viewer": {"read"}, "analyst": {"read", "triage", "investigate"},
         "responder": {"read", "triage", "investigate", "soar_plan"},
         "admin": {"read", "triage", "investigate", "soar_plan", "approve", "admin"}}


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 210_000)
    return f"pbkdf2_sha256${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, _ = stored.split("$")
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(password, salt), stored)


def can(role: str, permission: str) -> bool:
    return permission in ROLES.get(role, set())


def ai_status() -> dict:
    """Honest AI status: is a local LLM actually reachable, which models exist?"""
    url = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
    model = os.environ.get("OLLAMA_MODEL", "qwen2.5:3b")
    try:
        with urllib.request.urlopen(url + "/api/tags", timeout=3) as resp:
            models = [m["name"] for m in json.loads(resp.read()).get("models", [])]
        return {"ollama_reachable": True, "url": url, "configured_model": model,
                "installed_models": models,
                "model_ready": any(m.startswith(model.split(":")[0]) for m in models),
                "engine": "ollama-local + deterministic-evidence-engine"}
    except Exception:
        return {"ollama_reachable": False, "url": url, "configured_model": model,
                "installed_models": [], "model_ready": False,
                "engine": "deterministic-evidence-engine (install Ollama for LLM review)",
                "setup": f"Install Ollama, then: ollama pull {model} && ollama pull nomic-embed-text"}


def review_report(report: dict) -> dict:
    """Second-pass AI review: deterministic checks + optional LLM critique."""
    checks = {
        "has_evidence": bool(report.get("observed_evidence")),
        "citations_grounded": report.get("validation", {}).get("grounded", False),
        "states_uncertainty": bool(report.get("uncertainty")),
        "human_approval_required": any("approval" in s.lower()
                                       for s in report.get("human_reviewed_next_steps", [])),
        "injection_scanned": "prompt_injection_scan" in report,
    }
    critique = None
    if os.environ.get("PROHORI_USE_OLLAMA") != "0":
        critique = _ollama(
            "Review this SOC investigation report. Point out unsupported claims, "
            "missing evidence and safer next steps. Be brief.\n"
            + json.dumps(report, default=str)[:6000])
    return {"checks": checks, "passed": all(checks.values()),
            "llm_critique": critique,
            "reviewer": "ollama-local" if critique else "deterministic-checks"}
