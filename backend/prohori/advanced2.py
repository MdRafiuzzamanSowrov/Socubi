"""v4 advanced options: Sigma import, UEBA baselines, rule backtesting,
MITRE gap recommendations, incident priority queue, signed evidence bundles,
honeytokens and case management."""
from __future__ import annotations

import hashlib
import json
import math
import re
import statistics

from .core import RULES, detect, now_iso

MITRE_TACTICS = {
    "T1110": "Credential Access", "T1078": "Persistence", "T1059.001": "Execution",
    "T1003.001": "Credential Access", "T1021.002": "Lateral Movement",
    "T1048": "Exfiltration", "T1490": "Impact", "T1486": "Impact",
    "T1071.001": "Command and Control", "T1053.005": "Persistence",
    "T1562.001": "Defense Evasion", "T1083": "Discovery", "T1046": "Discovery",
    "T1105": "Command and Control", "T1070.001": "Defense Evasion",
    "T1136": "Persistence",
}
RECOMMENDED_RULES = {
    "T1041": "Exfiltration over C2 channel: large outbound transfer to rare domain",
    "T1055": "Process injection: remote thread creation into system process",
    "T1547.001": "Registry run key persistence",
    "T1027": "Obfuscated files: encoded command with high entropy",
    "T1566.001": "Spearphishing attachment execution from mail client child process",
    "T1078.002": "Domain account abuse outside working hours",
}


def parse_sigma(text: str) -> dict:
    """Parse a practical Sigma YAML subset (title/level/tags/keywords)."""
    title = _field(text, "title") or "Imported Sigma rule"
    level = (_field(text, "level") or "medium").lower()
    tags = re.findall(r"attack\.(t\d+(?:\.\d+)?)", text, re.I)
    keywords = re.findall(r"-\s*'([^']+)'|-\s*\"([^\"]+)\"", text)
    flat = [a or b for a, b in keywords]
    if not flat:
        flat = re.findall(r"(?:contains|endswith|startswith):\s*(\S+)", text)
    return {
        "id": "SIGMA-" + hashlib.sha1(title.encode()).hexdigest()[:8],
        "title": title,
        "severity": level if level in ("low", "medium", "high", "critical") else "medium",
        "mitre": tags[0].upper() if tags else "T1059",
        "keywords": [k.lower() for k in flat if k],
        "source": "sigma-import",
    }


def _field(text: str, name: str) -> str:
    match = re.search(rf"^{name}:\s*(.+)$", text, re.M)
    return match.group(1).strip().strip("'\"") if match else ""


def sigma_match(rule: dict, events: list[dict]) -> list[str]:
    hits = []
    for event in events:
        blob = (event.get("message", "") + " " + json.dumps(event.get("raw", {}))).lower()
        if rule["keywords"] and any(k in blob for k in rule["keywords"]):
            hits.append(event["id"])
    return hits


def ueba_baselines(events: list[dict]) -> dict:
    """Per-user behaviour baseline with z-score anomaly flags."""
    by_user: dict[str, dict] = {}
    for e in events:
        user = e.get("user") or "unknown"
        slot = by_user.setdefault(user, {"events": 0, "hosts": set(), "ips": set(), "hours": []})
        slot["events"] += 1
        slot["hosts"].add(e.get("host", ""))
        if e.get("src_ip"):
            slot["ips"].add(e["src_ip"])
        try:
            slot["hours"].append(int(str(e.get("ts", ""))[11:13]))
        except ValueError:
            pass
    counts = [v["events"] for v in by_user.values()] or [0]
    mean = statistics.mean(counts)
    stdev = statistics.pstdev(counts) or 1.0
    users = []
    for user, v in sorted(by_user.items()):
        z = (v["events"] - mean) / stdev
        flags = []
        if z > 1.5:
            flags.append(f"event volume z={z:.1f} above peer baseline")
        if len(v["hosts"]) >= 3:
            flags.append(f"touched {len(v['hosts'])} hosts")
        if v["hours"] and (min(v["hours"]) < 6 or max(v["hours"]) > 22):
            flags.append("activity outside working hours")
        users.append({"user": user, "events": v["events"], "hosts": sorted(v["hosts"]),
                      "ips": sorted(v["ips"]), "z_score": round(z, 2), "flags": flags})
    return {"users": users, "peer_mean_events": round(mean, 2)}


def rule_backtest(events: list[dict]) -> dict:
    """Backtest every detection rule over labeled events: per-rule precision."""
    labeled = events
    plain = [x["event"] if isinstance(x, dict) and "event" in x else x for x in labeled]
    alerts = detect(plain)
    labels = {}
    for x in labeled:
        if isinstance(x, dict) and "event" in x:
            labels[x["event"]["id"]] = x.get("label") == "attack"
        else:
            labels[x["id"]] = bool(x.get("label_attack"))
    per_rule = []
    for rule in RULES:
        fired = [a for a in alerts if a["rule_id"] == rule["id"]]
        tp = sum(1 for a in fired for eid in a.get("evidence_event_ids", []) if labels.get(eid))
        fp = sum(1 for a in fired for eid in a.get("evidence_event_ids", []) if not labels.get(eid))
        per_rule.append({
            "rule_id": rule["id"], "title": rule.get("name", rule["id"]), "alerts": len(fired),
            "true_positive_events": tp, "false_positive_events": fp,
            "precision": round(tp / (tp + fp), 3) if tp + fp else None,
        })
    return {"rules": sorted(per_rule, key=lambda r: r["alerts"], reverse=True),
            "note": "Backtest on labeled dataset; tune rules with low precision first."}


def mitre_gaps(alerts: list[dict]) -> dict:
    covered = {a["mitre"] for a in alerts}
    gaps = [{"mitre": tid, "recommendation": text}
            for tid, text in RECOMMENDED_RULES.items() if tid not in covered]
    tactics = {}
    for tid in covered:
        tactics[MITRE_TACTICS.get(tid, "Other")] = tactics.get(MITRE_TACTICS.get(tid, "Other"), 0) + 1
    return {"covered_techniques": sorted(covered), "tactic_counts": tactics,
            "recommended_next_rules": gaps}


def priority_queue(incidents: list[dict], alerts: list[dict]) -> list[dict]:
    """SLA-aware incident queue: risk, blast radius and age combined."""
    queue = []
    for inc in incidents:
        linked = [a for a in alerts if a["id"] in inc.get("alert_ids", [])]
        hosts = {a["host"] for a in linked if a.get("host")}
        score = inc.get("risk", 0) + min(20, 4 * len(hosts)) + min(10, len(linked))
        queue.append({
            "incident_id": inc["id"], "title": inc.get("title", ""),
            "risk": inc.get("risk", 0), "hosts_affected": sorted(hosts),
            "alerts": len(linked), "priority_score": score,
            "sla": "1h" if score >= 100 else "4h" if score >= 70 else "24h",
        })
    return sorted(queue, key=lambda q: q["priority_score"], reverse=True)


def evidence_bundle(incident: dict, alerts: list[dict], events: list[dict]) -> dict:
    linked_alerts = [a for a in alerts if a["id"] in incident.get("alert_ids", [])]
    event_ids = {eid for a in linked_alerts for eid in a.get("evidence_event_ids", [])}
    bundle = {
        "generated_at": now_iso(), "incident": incident, "alerts": linked_alerts,
        "events": [e for e in events if e["id"] in event_ids],
    }
    canonical = json.dumps(bundle, sort_keys=True, default=str)
    bundle["sha256"] = hashlib.sha256(canonical.encode()).hexdigest()
    bundle["verify"] = "Recompute SHA-256 over the bundle without this sha256/verify field."
    return bundle


HONEYTOKENS = {"svc_backup_admin": "honeytoken account", "canary-aws-key-01": "canary credential"}


def honeytoken_hits(events: list[dict]) -> list[dict]:
    hits = []
    for e in events:
        blob = json.dumps(e, default=str)
        for token, kind in HONEYTOKENS.items():
            if token in blob:
                hits.append({"event_id": e["id"], "token": token, "kind": kind,
                             "severity": "critical",
                             "action": "Any use is malicious by definition; isolate and investigate."})
    return hits


def entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {c: text.count(c) / len(text) for c in set(text)}
    return round(-sum(p * math.log2(p) for p in freq.values()), 3)


CASE_STATUSES = ("new", "triaging", "contained", "eradicated", "closed")


def update_case(store, incident_id: str, status: str, assignee: str = "") -> dict:
    if status not in CASE_STATUSES:
        return {"error": f"status must be one of {CASE_STATUSES}"}
    store.db.execute(
        "CREATE TABLE IF NOT EXISTS cases(incident_id TEXT PRIMARY KEY, status TEXT, "
        "assignee TEXT, updated TEXT)")
    store.db.execute("INSERT OR REPLACE INTO cases VALUES(?,?,?,?)",
                     (incident_id, status, assignee, now_iso()))
    store.db.commit()
    store.audit(assignee or "system", "case_update", f"{incident_id} -> {status}")
    return {"incident_id": incident_id, "status": status, "assignee": assignee}


def list_cases(store) -> list[dict]:
    store.db.execute(
        "CREATE TABLE IF NOT EXISTS cases(incident_id TEXT PRIMARY KEY, status TEXT, "
        "assignee TEXT, updated TEXT)")
    return [dict(r) for r in store.db.execute("SELECT * FROM cases ORDER BY updated DESC")]


AUTO_POLICY = [
    # action, min_risk, auto_allowed, reason
    ("notify_analyst", 0, True, "notification is reversible and zero blast radius"),
    ("create_case", 40, True, "case creation is bookkeeping only"),
    ("block_ip_temporary", 70, True, "temporary block with automatic rollback"),
    ("disable_honeytoken", 0, True, "honeytoken has no legitimate use"),
    ("isolate_host", 90, False, "host isolation needs human approval"),
    ("disable_user", 90, False, "account disable needs human approval"),
    ("kill_process", 80, False, "process kill needs human approval"),
]


def auto_response_plan(incidents: list[dict]) -> dict:
    """Policy-gated automatic response. Dry-run unless explicitly enabled
    with PROHORI_AUTO_RESPONSE=1 and a SOAR_LAB_WEBHOOK configured."""
    import os
    enabled = os.environ.get("PROHORI_AUTO_RESPONSE") == "1"
    webhook = bool(os.environ.get("SOAR_LAB_WEBHOOK"))
    decisions = []
    for inc in incidents:
        risk = inc.get("risk", 0)
        for action, min_risk, auto, reason in AUTO_POLICY:
            if risk < min_risk:
                continue
            decisions.append({
                "incident_id": inc["id"], "action": action, "risk": risk,
                "decision": "auto" if auto else "needs_human_approval",
                "reason": reason,
                "would_execute": bool(auto and enabled and webhook),
                "mode": "lab_execute" if (enabled and webhook) else "dry_run",
            })
    return {"enabled": enabled, "webhook_configured": webhook,
            "decisions": decisions,
            "note": "Dry-run by default. Set PROHORI_AUTO_RESPONSE=1 and "
                    "SOAR_LAB_WEBHOOK to execute low-blast-radius actions only."}
