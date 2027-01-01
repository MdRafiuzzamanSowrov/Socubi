"""PROHORI AI core: normalization, store, detection, graph, UEBA, risk.

Dependency-free (Python standard library only) so the platform runs anywhere.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import statistics
import uuid
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

MITRE = {
    "T1110": ("Brute Force", "Credential Access"),
    "T1078": ("Valid Accounts", "Defense Evasion"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1059.003": ("Windows Command Shell", "Execution"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1071.001": ("Web Protocols", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1021.002": ("SMB/Windows Admin Shares", "Lateral Movement"),
    "T1021.004": ("SSH", "Lateral Movement"),
    "T1003.001": ("LSASS Memory", "Credential Access"),
    "T1547.001": ("Registry Run Keys", "Persistence"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1087": ("Account Discovery", "Discovery"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1566.001": ("Spearphishing Attachment", "Initial Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1133": ("External Remote Services", "Initial Access"),
    "T1070.001": ("Clear Windows Event Logs", "Defense Evasion"),
}
TACTIC_WEIGHT = {
    "Initial Access": 8, "Execution": 10, "Persistence": 12, "Privilege Escalation": 14,
    "Defense Evasion": 10, "Credential Access": 16, "Discovery": 6,
    "Lateral Movement": 16, "Collection": 10, "Command and Control": 14,
    "Exfiltration": 18, "Impact": 20,
}

# Detection-as-code: each rule is data, versionable, testable in CI.
RULES = [
    {"id": "PRH-001", "name": "SSH brute force", "mitre": "T1110", "severity": "high",
     "match": {"action": "auth_failure", "service": "ssh"}, "threshold": 5, "window_min": 10,
     "group_by": ["src_ip", "user"]},
    {"id": "PRH-002", "name": "Successful login after failures", "mitre": "T1078", "severity": "critical",
     "sequence": ["auth_failure", "auth_success"], "window_min": 30, "group_by": ["src_ip", "user"]},
    {"id": "PRH-003", "name": "Encoded PowerShell", "mitre": "T1059.001", "severity": "high",
     "match": {"process": "powershell.exe"}, "contains": ["-enc", "encodedcommand", "frombase64string"]},
    {"id": "PRH-004", "name": "Download cradle", "mitre": "T1105", "severity": "high",
     "contains": ["downloadstring", "invoke-webrequest", "certutil -urlcache", "bitsadmin /transfer"]},
    {"id": "PRH-005", "name": "LSASS credential access", "mitre": "T1003.001", "severity": "critical",
     "contains": ["mimikatz", "sekurlsa", "lsass.exe", "lsass dump", "dump lsass"]},
    {"id": "PRH-006", "name": "SMB lateral movement", "mitre": "T1021.002", "severity": "high",
     "match": {"action": "smb_admin_share"}},
    {"id": "PRH-007", "name": "Ransomware shadow copy deletion", "mitre": "T1490", "severity": "critical",
     "contains": ["vssadmin delete shadows", "bcdedit /set", "wbadmin delete"]},
    {"id": "PRH-008", "name": "Mass file encryption", "mitre": "T1486", "severity": "critical",
     "match": {"action": "file_encrypt"}, "threshold": 20, "window_min": 5, "group_by": ["host", "user"]},
    {"id": "PRH-009", "name": "Scheduled task persistence", "mitre": "T1053.005", "severity": "medium",
     "contains": ["schtasks /create", "register-scheduledtask"]},
    {"id": "PRH-010", "name": "Registry run key persistence", "mitre": "T1547.001", "severity": "medium",
     "contains": ["currentversion\\run", "reg add"]},
    {"id": "PRH-011", "name": "Port scan / service discovery", "mitre": "T1046", "severity": "medium",
     "match": {"action": "port_scan"}},
    {"id": "PRH-012", "name": "Large outbound transfer", "mitre": "T1041", "severity": "high",
     "match": {"action": "net_out"}, "min_bytes": 50_000_000},
    {"id": "PRH-013", "name": "Honeypot interaction", "mitre": "T1190", "severity": "critical",
     "match": {"source": "honeypot"}},
    {"id": "PRH-014", "name": "Event log cleared", "mitre": "T1070.001", "severity": "high",
     "contains": ["wevtutil cl", "clear-eventlog", "audit log was cleared", "event log was cleared"]},
    {"id": "PRH-015", "name": "Account discovery burst", "mitre": "T1087", "severity": "medium",
     "contains": ["net user /domain", "net group", "whoami /all"]},
    {"id": "PRH-016", "name": "Known malicious IOC", "mitre": "T1071.001", "severity": "critical",
     "ioc": True},
    {"id": "PRH-017", "name": "Event log tampering", "mitre": "T1562.001", "severity": "high",
     "contains": ["stop-service eventlog", "sc stop eventlog", "wevtutil", "clear-eventlog",
                  "eventlog\start", "minint", "disable-eventlog", "auditpol /clear"]},
    {"id": "PRH-018", "name": "LOLBin proxy execution", "mitre": "T1218", "severity": "high",
     "contains": ["mshta", "rundll32", "regsvr32 /s", "cmstp", "mavinject", "installutil",
                  "regasm", "regsvcs", "hh.exe", "control.exe"]},
    {"id": "PRH-019", "name": "WMIC remote execution", "mitre": "T1047", "severity": "high",
     "contains": ["wmic process call create", "wmic /node", "win32_process"]},
    {"id": "PRH-020", "name": "Process injection", "mitre": "T1055", "severity": "critical",
     "contains": ["createremotethread", "ntcreatethreadex", "queueuserapc", "process hollowing",
                  "reflective dll", "psinject"]},
    {"id": "PRH-021", "name": "Credential dumping tool", "mitre": "T1003.001", "severity": "critical",
     "contains": ["procdump", "comsvcs.dll", "minidump", "sekurlsa", "mimikatz", "gsecdump",
                  "wce.exe", "pwdump"]},
    {"id": "PRH-022", "name": "PowerShell defense bypass", "mitre": "T1562.001", "severity": "high",
     "contains": ["-executionpolicy bypass", "-windowstyle hidden", "amsi", "set-mppreference",
                  "-noprofile -noninteractive"]},
    {"id": "PRH-023", "name": "New account creation", "mitre": "T1136", "severity": "high",
     "contains": ["net user /add", "new-localuser", "useradd", "add user"]},
    {"id": "PRH-024", "name": "Service creation persistence", "mitre": "T1543.003", "severity": "high",
     "contains": ["sc create", "new-service", "sc.exe create", "createservice"]},
    {"id": "PRH-025", "name": "PowerShell HTTP listener C2", "mitre": "T1071.001", "severity": "critical",
     "contains": ["httplistener", "http.listener", "netsh http add urlacl",
                  "system.net.httplistener", "start-httplistener"]},
]

ASSETS = {
    "dc-01": {"criticality": 10, "role": "Domain Controller", "kev": True},
    "srv-file-01": {"criticality": 8, "role": "File Server", "kev": False},
    "srv-web-01": {"criticality": 7, "role": "Web Server", "kev": True},
    "ws-rahim": {"criticality": 5, "role": "Workstation", "kev": False},
    "ws-finance": {"criticality": 9, "role": "Finance Workstation", "kev": False},
}
IOC_DB = {
    "185.220.101.4": {"type": "ip", "score": 95, "feed": "local-ti", "label": "known C2"},
    "evil-c2.example": {"type": "domain", "score": 98, "feed": "local-ti", "label": "C2 domain"},
    "45.155.204.117": {"type": "ip", "score": 88, "feed": "local-ti", "label": "scanner/bruteforce"},
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_ts(value) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except Exception:
        return datetime.now(timezone.utc)


def event_id(raw: dict) -> str:
    blob = json.dumps(raw, sort_keys=True, default=str).encode()
    return "evt_" + hashlib.sha256(blob).hexdigest()[:16]


def normalize(source: str, raw: dict) -> dict:
    """Normalize Wazuh / Suricata / Sysmon / auth.log / generic into one schema (OCSF-inspired)."""
    raw = dict(raw or {})
    msg = str(raw.get("message") or raw.get("msg") or raw.get("command_line") or raw.get("alert", {}).get("signature", "") if isinstance(raw.get("alert"), dict) else raw.get("message", ""))
    ev = {
        "id": raw.get("id") or event_id(raw),
        "ts": parse_ts(raw.get("ts") or raw.get("timestamp") or raw.get("@timestamp")).isoformat(),
        "source": source,
        "host": raw.get("host") or raw.get("hostname") or raw.get("agent", {}).get("name") if isinstance(raw.get("agent"), dict) else raw.get("host", "unknown"),
        "user": raw.get("user") or raw.get("username") or raw.get("srcuser") or "",
        "src_ip": raw.get("src_ip") or raw.get("srcip") or raw.get("source_ip") or "",
        "dst_ip": raw.get("dst_ip") or raw.get("dest_ip") or raw.get("destination_ip") or "",
        "domain": raw.get("domain") or raw.get("dns_query") or "",
        "process": (raw.get("process") or raw.get("image") or "").split("\\")[-1].lower(),
        "action": raw.get("action") or "",
        "service": raw.get("service") or raw.get("protocol") or "",
        "bytes_out": int(raw.get("bytes_out") or raw.get("bytes") or 0),
        "message": msg,
        "raw": raw,
    }
    text = (ev["message"] + " " + json.dumps(raw, default=str)).lower()
    if not ev["action"]:
        if any(k in text for k in ("failed password", "authentication failure",
                                   "authentication failed", "attempt to login using a non-existent user",
                                   "invalid user", "multiple authentication failures",
                                   "brute force", "login failure", "failed login")):
            ev["action"] = "auth_failure"
            ev["service"] = ev["service"] or ("ssh" if "sshd" in text or "ssh" in text else "")
        elif any(k in text for k in ("accepted password", "session opened",
                                     "authentication success", "login success")):
            ev["action"], ev["service"] = "auth_success", ev["service"] or "ssh"
        elif "sudo" in text:
            ev["action"] = "sudo"
        elif any(k in text for k in ("port scan", "nmap", "reconnaissance")):
            ev["action"] = "port_scan"
        elif source == "honeypot":
            ev["action"] = "honeypot_hit"
    if not ev["src_ip"]:
        m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ev["message"])
        if m:
            ev["src_ip"] = m.group(0)
    if not ev["user"]:
        m = re.search(r"for (?:invalid user )?([\w.\-]+) from", ev["message"])
        if m:
            ev["user"] = m.group(1)
    return ev


class Store:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, ts TEXT, source TEXT, host TEXT,
          user TEXT, src_ip TEXT, action TEXT, data TEXT);
        CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, ts TEXT, rule_id TEXT, severity TEXT,
          mitre TEXT, host TEXT, user TEXT, src_ip TEXT, risk INTEGER, status TEXT, data TEXT);
        CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, title TEXT, severity TEXT,
          risk INTEGER, status TEXT, data TEXT);
        CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT,
          actor TEXT, action TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
        CREATE TABLE IF NOT EXISTS feedback(alert_id TEXT, verdict TEXT, ts TEXT);
        CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
        CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
        CREATE INDEX IF NOT EXISTS idx_alerts_risk ON alerts(risk);
        """)
        self.db.commit()

    def stats(self) -> dict:
        tables = {}
        for name in ("events", "alerts", "incidents", "audit", "vectors"):
            try:
                tables[name] = self.db.execute(
                    f"SELECT COUNT(*) c FROM {name}").fetchone()["c"]
            except sqlite3.OperationalError:
                tables[name] = 0
        size = 0
        if self.path != ":memory:":
            p = Path(self.path)
            size = p.stat().st_size if p.exists() else 0
        return {"engine": "sqlite (WAL)", "path": self.path, "size_bytes": size,
                "tables": tables, "audit_chain_valid": self.verify_audit()}

    def audit(self, actor: str, action: str, detail: str) -> dict:
        row = self.db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "GENESIS"
        ts = now_iso()
        h = hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{detail}".encode()).hexdigest()
        self.db.execute("INSERT INTO audit(ts,actor,action,detail,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                        (ts, actor, action, detail, prev, h))
        self.db.commit()
        return {"ts": ts, "actor": actor, "action": action, "detail": detail, "hash": h, "prev_hash": prev}

    def verify_audit(self) -> bool:
        prev = "GENESIS"
        for r in self.db.execute("SELECT * FROM audit ORDER BY seq"):
            expect = hashlib.sha256(f"{prev}|{r['ts']}|{r['actor']}|{r['action']}|{r['detail']}".encode()).hexdigest()
            if expect != r["hash"] or r["prev_hash"] != prev:
                return False
            prev = r["hash"]
        return True

    def add_events(self, events: list[dict]) -> int:
        added = 0
        for e in events:
            cur = self.db.execute(
                "INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?)",
                (e["id"], e["ts"], e["source"], e["host"], e["user"], e["src_ip"], e["action"],
                 json.dumps(e, default=str)))
            added += cur.rowcount
        self.db.commit()
        return added

    def events(self) -> list[dict]:
        out = []
        for r in self.db.execute("SELECT data FROM events ORDER BY ts"):
            try:
                out.append(json.loads(r["data"]))
            except (ValueError, TypeError):
                continue  # skip a corrupt row instead of crashing every request
        return out

    def save_alerts(self, alerts: list[dict]) -> None:
        for a in alerts:
            self.db.execute("INSERT OR REPLACE INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                            (a["id"], a["ts"], a["rule_id"], a["severity"], a["mitre"], a["host"],
                             a["user"], a["src_ip"], a["risk"], a.get("status", "open"),
                             json.dumps(a, default=str)))
        self.db.commit()

    def alerts(self) -> list[dict]:
        return [json.loads(r["data"]) for r in
                self.db.execute("SELECT data FROM alerts ORDER BY risk DESC, ts DESC")]

    def save_incidents(self, incidents: list[dict]) -> None:
        self.db.execute("DELETE FROM incidents")
        for i in incidents:
            self.db.execute("INSERT OR REPLACE INTO incidents VALUES(?,?,?,?,?,?)",
                            (i["id"], i["title"], i["severity"], i["risk"], i["status"],
                             json.dumps(i, default=str)))
        self.db.commit()

    def incidents(self) -> list[dict]:
        return [json.loads(r["data"]) for r in
                self.db.execute("SELECT data FROM incidents ORDER BY risk DESC")]

    def audit_log(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 100")]


def _matches(rule: dict, e: dict) -> bool:
    for k, v in rule.get("match", {}).items():
        if str(e.get(k, "")).lower() != str(v).lower():
            return False
    if rule.get("contains"):
        text = (e.get("message", "") + " " + json.dumps(e.get("raw", {}), default=str)).lower()
        if not any(c.lower() in text for c in rule["contains"]):
            return False
    if rule.get("min_bytes") and e.get("bytes_out", 0) < rule["min_bytes"]:
        return False
    if rule.get("ioc"):
        return e.get("src_ip") in IOC_DB or e.get("dst_ip") in IOC_DB or e.get("domain") in IOC_DB
    return True


def risk_score(rule: dict, e: dict, ueba: float = 0.0) -> tuple[int, list[str]]:
    """Explainable 0-100 risk: every point has a stated reason."""
    reasons, score = [], {"low": 15, "medium": 30, "high": 50, "critical": 65}[rule["severity"]]
    reasons.append(f"base severity {rule['severity']} = {score}")
    tactic = MITRE.get(rule["mitre"], ("", ""))[1]
    tw = TACTIC_WEIGHT.get(tactic, 5)
    score += tw // 2
    reasons.append(f"MITRE tactic {tactic} +{tw // 2}")
    asset = ASSETS.get(e.get("host", ""), {"criticality": 4})
    add = asset["criticality"]
    score += add
    reasons.append(f"asset criticality {asset.get('role', 'unknown')} +{add}")
    if asset.get("kev"):
        score += 5
        reasons.append("asset has known-exploited vuln (KEV) +5")
    for key in ("src_ip", "dst_ip", "domain"):
        if e.get(key) in IOC_DB:
            score += 10
            reasons.append(f"threat-intel IOC {e[key]} ({IOC_DB[e[key]]['label']}) +10")
            break
    if ueba:
        add = min(15, int(ueba * 3))
        score += add
        reasons.append(f"UEBA anomaly z={ueba:.1f} +{add}")
    return min(100, score), reasons


def detect(events: list[dict], ueba_scores: dict | None = None) -> list[dict]:
    ueba_scores = ueba_scores or {}
    alerts, seen = [], set()

    def emit(rule, evs):
        e = evs[-1]
        key = (rule["id"], e.get("host"), e.get("user"), e.get("src_ip"),
               tuple(x["id"] for x in evs))
        if key in seen:
            return
        seen.add(key)
        risk, reasons = risk_score(rule, e, ueba_scores.get(e.get("user", ""), 0.0))
        alerts.append({
            "id": "al_" + hashlib.sha256(str(key).encode()).hexdigest()[:12],
            "ts": e["ts"], "rule_id": rule["id"], "title": rule["name"],
            "severity": rule["severity"], "mitre": rule["mitre"],
            "technique": MITRE.get(rule["mitre"], ("", ""))[0],
            "tactic": MITRE.get(rule["mitre"], ("", ""))[1],
            "host": e.get("host", ""), "user": e.get("user", ""), "src_ip": e.get("src_ip", ""),
            "risk": risk, "risk_reasons": reasons, "status": "open",
            "evidence_event_ids": [x["id"] for x in evs],
        })

    for rule in RULES:
        if rule.get("sequence"):
            first, second = rule["sequence"]
            window = rule.get("window_min", 30) * 60
            fails = [e for e in events if e["action"] == first]
            for e in events:
                if e["action"] != second:
                    continue
                prior = [f for f in fails
                         if all(f.get(g) == e.get(g) for g in rule.get("group_by", []))
                         and 0 <= (parse_ts(e["ts"]) - parse_ts(f["ts"])).total_seconds() <= window]
                if len(prior) >= 3:
                    emit(rule, prior[-5:] + [e])
            continue
        hits = [e for e in events if _matches(rule, e)]
        threshold = rule.get("threshold", 1)
        if threshold <= 1:
            for e in hits:
                emit(rule, [e])
        else:
            groups = defaultdict(list)
            for e in hits:
                groups[tuple(e.get(g, "") for g in rule.get("group_by", ["host"]))].append(e)
            window = rule.get("window_min", 10) * 60
            for evs in groups.values():
                evs.sort(key=lambda x: x["ts"])
                i = 0
                while i < len(evs):
                    burst = [x for x in evs[i:] if
                             (parse_ts(x["ts"]) - parse_ts(evs[i]["ts"])).total_seconds() <= window]
                    if len(burst) >= threshold:
                        emit(rule, burst)
                        i += len(burst)  # next burst can alert again
                    else:
                        i += 1
    return sorted(alerts, key=lambda a: -a["risk"])


def correlate(alerts: list[dict]) -> list[dict]:
    """Group alerts sharing host/user/IP into incidents (union-find)."""
    parent = list(range(len(alerts)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        parent[find(a)] = find(b)

    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            a, b = alerts[i], alerts[j]
            shared = [k for k in ("host", "user", "src_ip") if a.get(k) and a[k] == b.get(k)]
            if shared:
                union(i, j)
    groups = defaultdict(list)
    for i, a in enumerate(alerts):
        groups[find(i)].append(a)
    incidents = []
    for group in groups.values():
        group.sort(key=lambda a: a["ts"])
        tactics = []
        for a in group:
            if a["tactic"] not in tactics:
                tactics.append(a["tactic"])
        risk = min(100, max(a["risk"] for a in group) + 3 * (len(group) - 1))
        incidents.append({
            "id": "inc_" + hashlib.sha256("".join(sorted(a["id"] for a in group)).encode()).hexdigest()[:12],
            "title": f"{group[0]['title']} → {group[-1]['title']}" if len(group) > 1 else group[0]["title"],
            "severity": max(group, key=lambda a: a["risk"])["severity"],
            "risk": risk, "status": "open", "alert_ids": [a["id"] for a in group],
            "hosts": sorted({a["host"] for a in group if a["host"]}),
            "users": sorted({a["user"] for a in group if a["user"]}),
            "src_ips": sorted({a["src_ip"] for a in group if a["src_ip"]}),
            "tactics": tactics,
            "evidence_event_ids": sorted({eid for a in group for eid in a["evidence_event_ids"]}),
            "first_seen": group[0]["ts"], "last_seen": group[-1]["ts"],
        })
    return sorted(incidents, key=lambda i: -i["risk"])


def build_graph(events: list[dict], alerts: list[dict]) -> dict:
    nodes, edges = {}, []

    def node(nid, kind, label):
        if nid and nid not in nodes:
            nodes[nid] = {"id": nid, "kind": kind, "label": label}

    def edge(a, b, rel):
        if a and b and a != b:
            edges.append({"source": a, "target": b, "relation": rel})

    for e in events:
        if e.get("src_ip"):
            node("ip:" + e["src_ip"], "ip", e["src_ip"])
        if e.get("host"):
            node("host:" + e["host"], "host", e["host"])
        if e.get("user"):
            node("user:" + e["user"], "user", e["user"])
        if e.get("domain"):
            node("domain:" + e["domain"], "domain", e["domain"])
        edge("ip:" + e["src_ip"] if e.get("src_ip") else "", "host:" + e["host"] if e.get("host") else "", e.get("action") or "connects")
        edge("user:" + e["user"] if e.get("user") else "", "host:" + e["host"] if e.get("host") else "", "uses")
        edge("host:" + e["host"] if e.get("host") else "", "domain:" + e["domain"] if e.get("domain") else "", "resolves")
    for a in alerts:
        node("alert:" + a["id"], "alert", a["title"])
        edge("alert:" + a["id"], "host:" + a["host"] if a.get("host") else "", a["mitre"])
    # dedupe edges
    uniq = {(e["source"], e["target"], e["relation"]): e for e in edges}
    return {"nodes": list(nodes.values()), "edges": list(uniq.values())}


def attack_path(graph: dict, start: str, goal: str) -> list[str]:
    adj = defaultdict(list)
    for e in graph["edges"]:
        adj[e["source"]].append(e["target"])
    queue, prev = deque([start]), {start: None}
    while queue:
        cur = queue.popleft()
        if cur == goal:
            path = []
            while cur:
                path.append(cur)
                cur = prev[cur]
            return list(reversed(path))
        for nxt in adj[cur]:
            if nxt not in prev:
                prev[nxt] = cur
                queue.append(nxt)
    return []


def ueba(events: list[dict]) -> dict:
    """Per-user behaviour baselines: login hour, failure rate, host spread, volume."""
    by_user = defaultdict(list)
    for e in events:
        if e.get("user"):
            by_user[e["user"]].append(e)
    result = {}
    for user, evs in by_user.items():
        hours = [parse_ts(e["ts"]).hour for e in evs]
        failures = sum(1 for e in evs if e["action"] == "auth_failure")
        hosts = {e["host"] for e in evs if e.get("host")}
        bytes_out = sum(e.get("bytes_out", 0) for e in evs)
        odd_hour = sum(1 for h in hours if h < 6 or h > 22)
        score = 0.0
        signals = []
        if failures >= 5:
            score += min(4, failures / 3)
            signals.append(f"{failures} auth failures")
        if odd_hour:
            score += odd_hour * 0.8
            signals.append(f"{odd_hour} odd-hour events")
        if len(hosts) >= 3:
            score += len(hosts) - 2
            signals.append(f"touched {len(hosts)} hosts")
        if bytes_out > 50_000_000:
            score += 3
            signals.append(f"{bytes_out // 1_000_000} MB outbound")
        result[user] = {"user": user, "events": len(evs), "failures": failures,
                        "hosts": sorted(hosts), "bytes_out": bytes_out,
                        "anomaly_score": round(score, 2), "signals": signals}
    return result


def mitre_coverage(alerts: list[dict]) -> list[dict]:
    fired = Counter(a["mitre"] for a in alerts)
    covered_by_rules = {r["mitre"] for r in RULES}
    return [{"technique_id": tid, "technique": name, "tactic": tactic,
             "alerts": fired.get(tid, 0), "rule_coverage": tid in covered_by_rules}
            for tid, (name, tactic) in sorted(MITRE.items())]
