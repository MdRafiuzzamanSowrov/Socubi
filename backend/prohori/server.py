"""PROHORI AI API server (stdlib http.server). Run:
    python3 -m backend.prohori.server --port 8000
"""
from __future__ import annotations

import argparse
import json
import os
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .advanced import ai_status, investigate, purple_run, review_report, soar_plan
from .advanced2 import (auto_response_plan, evidence_bundle, honeytoken_hits, list_cases, mitre_gaps,
                        parse_sigma, priority_queue, rule_backtest, sigma_match,
                        ueba_baselines, update_case)
from .auth import Auth
from .dataset import (evaluate_detection, generate_labeled_dataset,
                      import_events, injection_benchmark)
from .integrations import integration_status, threat_intel_lookup, wazuh_fetch_alerts
from .rag import VectorStore, hybrid_search
from .soar_executor import execute_action
from .core import Store, build_graph, correlate, detect, mitre_coverage, normalize, ueba
from .demo import demo_events

ROOT = Path(__file__).resolve().parents[2]
STORE = Store(os.environ.get("PROHORI_DB", str(ROOT / "data" / "prohori.db")))
LOCK = threading.RLock()  # one sqlite connection: serialize requests


def refresh() -> dict:
    events = STORE.events()
    u = ueba(events)
    alerts = detect(events, {k: v["anomaly_score"] for k, v in u.items()})
    incidents = correlate(alerts)
    STORE.save_alerts(alerts)
    STORE.save_incidents(incidents)
    return {"events": events, "alerts": alerts, "incidents": incidents, "ueba": u}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        with LOCK:
            return self._get()

    def _get(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            page = ROOT / "frontend" / "index.html"
            if page.exists():
                return self._send(200, page.read_bytes(), "text/html; charset=utf-8")
            return self._send(200, b"<h1>PROHORI AI</h1><p>Frontend missing. POST /api/demo/seed</p>",
                              "text/html")
        state = refresh()
        if path == "/api/health":
            return self._send(200, {"status": "ok", "service": "prohori-ai", "version": "4.3.0"})
        if path == "/api/overview":
            sev = Counter(a["severity"] for a in state["alerts"])
            cov_items = mitre_coverage(state["alerts"])
            covered = sum(1 for c in cov_items if c["rule_coverage"])
            hosts = sorted({e["host"] for e in state["events"] if e.get("host")})
            max_risk = max([a["risk"] for a in state["alerts"]], default=0)
            return self._send(200, {
                "events": len(state["events"]), "alerts": len(state["alerts"]),
                "incidents": len(state["incidents"]), "severity": dict(sev),
                "max_risk": max_risk, "overall_risk": max_risk,
                "hosts": hosts, "asset_count": len(hosts),
                "coverage_percent": round(covered / len(cov_items) * 100, 1) if cov_items else 0,
                "health": "operational",
                "audit_chain_valid": STORE.verify_audit(),
            })
        if path == "/api/alerts":
            return self._send(200, {"items": state["alerts"]})
        if path == "/api/incidents":
            return self._send(200, {"items": state["incidents"]})
        if path == "/api/graph":
            return self._send(200, build_graph(state["events"], state["alerts"]))
        if path == "/api/mitre":
            return self._send(200, {"items": mitre_coverage(state["alerts"])})
        if path == "/api/ueba":
            return self._send(200, {"items": sorted(state["ueba"].values(),
                                                    key=lambda x: -x["anomaly_score"])})
        if path == "/api/coverage":
            return self._send(200, {"items": [purple_run(s) for s in
                                              ("ssh_intrusion", "ransomware", "credential_theft")]})
        if path == "/api/soar/auto":
            return self._send(200, auto_response_plan(state["incidents"]))
        if path == "/api/advanced/ueba":
            return self._send(200, ueba_baselines(state["events"]))
        if path == "/api/advanced/mitre-gaps":
            return self._send(200, mitre_gaps(state["alerts"]))
        if path == "/api/advanced/priority-queue":
            return self._send(200, {"items": priority_queue(state["incidents"], state["alerts"])})
        if path == "/api/advanced/honeytokens":
            return self._send(200, {"hits": honeytoken_hits(state["events"])})
        if path == "/api/cases":
            return self._send(200, {"items": list_cases(STORE)})
        if path == "/api/integrations/status":
            return self._send(200, integration_status())
        if path == "/api/benchmark/injection":
            return self._send(200, injection_benchmark())
        if path == "/api/db/stats":
            return self._send(200, STORE.stats())
        if path == "/api/ai/status":
            return self._send(200, ai_status())
        if path == "/api/dataset/evaluate":
            return self._send(200, evaluate_detection())
        if path == "/api/audit":
            return self._send(200, {"items": STORE.audit_log(),
                                    "chain_valid": STORE.verify_audit()})
        return self._send(404, {"error": "not found", "path": path})

    def do_POST(self):
        with LOCK:
            return self._post()

    def _post(self):
        path = self.path.split("?")[0]
        body = self._body()
        if path == "/api/demo/seed":
            added = STORE.add_events(demo_events())
            STORE.audit("system", "demo_seed", f"{added} synthetic demo events")
            state = refresh()
            return self._send(200, {"added": added, "alerts": len(state["alerts"]),
                                    "incidents": len(state["incidents"])})
        if path == "/api/ingest":
            source = body.get("source", "generic")
            events = [normalize(source, e) for e in body.get("events", [])]
            added = STORE.add_events(events)
            STORE.audit("ingest", "events", f"{added} events from {source}")
            state = refresh()
            return self._send(200, {"added": added, "alerts": len(state["alerts"])})
        state = refresh()
        if path == "/api/ai/investigate":
            inc = next((i for i in state["incidents"]
                        if i["id"] == body.get("incident_id")), None)
            if not inc and state["incidents"]:
                inc = state["incidents"][0]
            if not inc:
                return self._send(404, {"error": "no incident; seed demo first"})
            report = investigate(inc, state["alerts"], state["events"])
            STORE.audit("ai-analyst", "investigate", inc["id"])
            return self._send(200, report)
        if path == "/api/soar/execute":
            result = execute_action(body.get("action", ""), body.get("target_ip", ""),
                                    body.get("approved_by"))
            STORE.audit(body.get("approved_by") or "auto-response", "soar_execute",
                        f"{body.get('action')} {body.get('target_ip','')} -> {result.get('executed')}")
            return self._send(200, result)
        if path == "/api/ai/rag":
            return self._send(200, hybrid_search(STORE, body.get("query", "")))
        if path == "/api/rag/index":
            return self._send(200, VectorStore(STORE).index_knowledge())
        if path == "/api/ai/review":
            inc = next((i for i in state["incidents"]
                        if i["id"] == body.get("incident_id")), None)
            if not inc and state["incidents"]:
                inc = state["incidents"][0]
            if not inc:
                return self._send(404, {"error": "no incident; seed demo first"})
            report = investigate(inc, state["alerts"], state["events"])
            return self._send(200, {"report": report, "review": review_report(report)})
        if path == "/api/dataset/generate":
            labeled = generate_labeled_dataset()
            added = STORE.add_events([x["event"] for x in labeled])
            STORE.audit("dataset", "generate", f"{added} labeled events")
            return self._send(200, {"added": added, "evaluation": evaluate_detection(labeled)})
        if path == "/api/dataset/import":
            events = import_events(body.get("content", ""), body.get("source", "import"))
            added = STORE.add_events(events)
            STORE.audit("dataset", "import", f"{added} events")
            state = refresh()
            return self._send(200, {"parsed": len(events), "added": added,
                                    "alerts": len(state["alerts"])})
        if path == "/api/soar/plan":
            inc = next((i for i in state["incidents"]
                        if i["id"] == body.get("incident_id")), None)
            if not inc and state["incidents"]:
                inc = state["incidents"][0]
            if not inc:
                return self._send(404, {"error": "no incident; seed demo first"})
            plan = soar_plan(inc, body.get("action", "block_ip"),
                             body.get("approved_by"), body.get("mode", "dry_run"))
            STORE.audit("soar", "plan", f"{plan.get('action')} for {inc['id']}")
            return self._send(200, plan)
        if path == "/api/advanced/sigma/import":
            rule = parse_sigma(body.get("sigma", ""))
            return self._send(200, {"rule": rule,
                                    "matched_event_ids": sigma_match(rule, state["events"])})
        if path == "/api/advanced/rule-backtest":
            from .dataset import generate_labeled_dataset
            return self._send(200, rule_backtest(generate_labeled_dataset()))
        if path == "/api/advanced/evidence-bundle":
            inc = next((i for i in state["incidents"]
                        if i["id"] == body.get("incident_id")), None)
            if not inc and state["incidents"]:
                inc = state["incidents"][0]
            if not inc:
                return self._send(404, {"error": "no incident"})
            return self._send(200, evidence_bundle(inc, state["alerts"], state["events"]))
        if path == "/api/cases/update":
            return self._send(200, update_case(STORE, body.get("incident_id", ""),
                                               body.get("status", "new"),
                                               body.get("assignee", "")))
        if path == "/api/ollama/pull":
            # Allowlisted model pull through the local Ollama API, so an
            # approved remote operator can fetch embeddings without SSH.
            import urllib.request as _u
            model = body.get("model", "")
            allowed = {"nomic-embed-text", "qwen2.5:1.5b", "qwen2.5:3b"}
            if model not in allowed:
                return self._send(400, {"error": "model not allowlisted", "allowed": sorted(allowed)})
            try:
                req = _u.Request("http://127.0.0.1:11434/api/pull",
                                 data=json.dumps({"name": model, "stream": False}).encode(),
                                 headers={"Content-Type": "application/json"})
                with _u.urlopen(req, timeout=600) as resp:
                    result = json.loads(resp.read() or b"{}")
                STORE.audit("operator", "ollama_pull", model)
                return self._send(200, {"model": model, "status": result.get("status", "done")})
            except Exception as exc:
                return self._send(502, {"error": f"Ollama pull failed: {exc}"})
        if path == "/api/auth/register":
            return self._send(200, Auth(STORE).create_user(
                body.get("username", ""), body.get("password", ""), body.get("role", "analyst")))
        if path == "/api/auth/login":
            return self._send(200, Auth(STORE).login(
                body.get("username", ""), body.get("password", "")))
        if path == "/api/incidents/note":
            auth = Auth(STORE)
            user = auth.require(body.get("token", ""), "triage")
            if not user:
                return self._send(401, {"error": "login with analyst role required"})
            return self._send(200, auth.add_note(body.get("incident_id", ""),
                                                 user["username"], body.get("text", "")))
        if path == "/api/incidents/timeline":
            inc = next((i for i in state["incidents"]
                        if i["id"] == body.get("incident_id")), None)
            if not inc and state["incidents"]:
                inc = state["incidents"][0]
            if not inc:
                return self._send(404, {"error": "no incident"})
            return self._send(200, {"items": Auth(STORE).timeline(inc, state["alerts"])})
        if path == "/api/wazuh/sync":
            result = wazuh_fetch_alerts()
            if result.get("events"):
                STORE.add_events(result["events"])
                refresh()
            return self._send(200, {k: v for k, v in result.items() if k != "events"})
        if path == "/api/threat-intel/lookup":
            return self._send(200, threat_intel_lookup(body.get("indicator", "")))
        if path == "/api/demo/clear":
            for table in ("events", "alerts", "incidents"):
                STORE.db.execute(f"DELETE FROM {table}")
            STORE.db.commit()
            STORE.audit("system", "demo_clear", "events/alerts/incidents cleared")
            return self._send(200, {"cleared": True})
        if path == "/api/purple/run":
            result = purple_run(body.get("scenario", "ssh_intrusion"))
            STORE.audit("purple-team", "run", body.get("scenario", "ssh_intrusion"))
            return self._send(200, result)
        return self._send(404, {"error": "not found", "path": path})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    (ROOT / "data").mkdir(exist_ok=True)
    print(f"PROHORI AI running at http://{args.host}:{args.port}")
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
