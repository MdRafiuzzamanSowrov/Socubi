"""PROHORI AI production API (FastAPI).

Wraps the proven detection core in backend.prohori unchanged: the same
detect()/correlate()/mitre_coverage()/hybrid_search()/auto_response_plan()
that are live-verified on vici. This layer only changes transport
(FastAPI/uvicorn) and, via models.py, the storage target (PostgreSQL).
The SQLite Store remains the event source until the PG repository swap;
endpoints report that honestly in /api/health.
"""
from __future__ import annotations

import os
import sys
import threading
from collections import Counter
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.prohori.advanced2 import auto_response_plan  # noqa: E402
from backend.prohori.core import (  # noqa: E402
    Store, correlate, detect, mitre_coverage, ueba)
from backend.prohori.integrations import wazuh_fetch_alerts  # noqa: E402
from backend.prohori.rag import hybrid_search  # noqa: E402

DATABASE_URL = os.environ.get("DATABASE_URL", "")
VECTOR_STORE = Store(os.environ.get("PROHORI_DB", str(ROOT / "data" / "prohori.db")))
if DATABASE_URL:
    from .auth_pg import SqlAuth
    from .repository import SqlRepository
    STORE = SqlRepository(DATABASE_URL)
    AUTH = SqlAuth(STORE.Session, audit=STORE.audit)
    STORAGE = "sqlalchemy (DATABASE_URL)"
else:
    from backend.prohori.auth import Auth
    STORE = VECTOR_STORE
    AUTH = Auth(STORE)
    STORAGE = "sqlite-core (set DATABASE_URL for PostgreSQL)"
LOCK = threading.RLock()

app = FastAPI(title="PROHORI AI", version="4.3.0-prod-scaffold")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("CORS_ORIGINS", "http://localhost:5173").split(","),
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def refresh() -> dict:
    events = STORE.events()
    u = ueba(events)
    alerts = detect(events, {k: v["anomaly_score"] for k, v in u.items()})
    incidents = correlate(alerts)
    STORE.save_alerts(alerts)
    STORE.save_incidents(incidents)
    return {"events": events, "alerts": alerts, "incidents": incidents}


class RagQuery(BaseModel):
    query: str = ""


class SyncRequest(BaseModel):
    limit: int = 100


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "service": "prohori-ai", "version": "4.3.0",
            "stack": "fastapi", "storage": STORAGE}


@app.get("/api/overview")
def overview() -> dict:
    with LOCK:
        state = refresh()
    sev = Counter(a["severity"] for a in state["alerts"])
    cov = mitre_coverage(state["alerts"])
    covered = sum(1 for c in cov if c["rule_coverage"])
    hosts = sorted({e["host"] for e in state["events"] if e.get("host")})
    max_risk = max([a["risk"] for a in state["alerts"]], default=0)
    return {
        "events": len(state["events"]), "alerts": len(state["alerts"]),
        "incidents": len(state["incidents"]), "severity": dict(sev),
        "max_risk": max_risk, "overall_risk": max_risk,
        "hosts": hosts, "asset_count": len(hosts),
        "coverage_percent": round(covered / len(cov) * 100, 1) if cov else 0,
        "health": "operational", "audit_chain_valid": STORE.verify_audit(),
    }


@app.get("/api/alerts")
def alerts() -> dict:
    with LOCK:
        return {"items": refresh()["alerts"]}


@app.get("/api/incidents")
def incidents() -> dict:
    with LOCK:
        return {"items": refresh()["incidents"]}


@app.get("/api/mitre")
def mitre() -> dict:
    with LOCK:
        return {"items": mitre_coverage(refresh()["alerts"])}


@app.post("/api/wazuh/sync")
def wazuh_sync(req: SyncRequest) -> dict:
    result = wazuh_fetch_alerts(limit=req.limit)
    events = result.pop("events", [])
    if events:
        with LOCK:
            STORE.add_events(events)
            refresh()
    return {**result, "fetched": len(events)}


@app.post("/api/ai/rag")
def ai_rag(req: RagQuery) -> dict:
    with LOCK:
        return hybrid_search(VECTOR_STORE, req.query)


@app.get("/api/soar/auto")
def soar_auto() -> dict:
    with LOCK:
        return auto_response_plan(refresh()["incidents"])


class AuthRequest(BaseModel):
    username: str
    password: str
    role: str = "analyst"


def current_user(authorization: str = Header(default="")) -> dict:
    token = authorization.removeprefix("Bearer ").strip()
    user = AUTH.whoami(token)
    if not user:
        raise HTTPException(status_code=401, detail="invalid or expired session")
    return user


def require_permission(permission: str):
    def dep(user: dict = Depends(current_user)) -> dict:
        from backend.prohori.advanced import can
        if not can(user["role"], permission):
            raise HTTPException(status_code=403, detail=f"requires {permission} permission")
        return user
    return dep


@app.post("/api/auth/register")
def auth_register(req: AuthRequest) -> dict:
    with LOCK:
        result = AUTH.create_user(req.username, req.password, req.role)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result


@app.post("/api/auth/login")
def auth_login(req: AuthRequest) -> dict:
    with LOCK:
        result = AUTH.login(req.username, req.password)
    if "error" in result:
        raise HTTPException(status_code=401, detail=result["error"])
    return result


@app.get("/api/auth/me")
def auth_me(user: dict = Depends(current_user)) -> dict:
    return user


@app.get("/api/admin/ping")
def admin_ping(user: dict = Depends(require_permission("admin"))) -> dict:
    return {"ok": True, "user": user}
