"""SQLAlchemy repository: same interface the FastAPI layer uses on the
proven SQLite Store, backed by PostgreSQL when DATABASE_URL is set
(sqlite URL also works, which is how tests verify it)."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from sqlalchemy import func, select

from .models import Alert, AuditEntry, Event, Incident, make_session_factory


def _parse_ts(value) -> datetime:
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)


class SqlRepository:
    storage_label = "sqlalchemy (DATABASE_URL)"

    def __init__(self, database_url: str):
        self.Session = make_session_factory(database_url)

    def add_events(self, events: list[dict]) -> int:
        added = 0
        with self.Session() as s:
            for e in events:
                if s.get(Event, e["id"]):
                    continue
                s.add(Event(id=e["id"], ts=_parse_ts(e["ts"]), source=e.get("source", ""),
                            host=e.get("host", ""), user=e.get("user", ""),
                            src_ip=e.get("src_ip", ""), action=e.get("action", ""), data=e))
                added += 1
            s.commit()
        return added

    def events(self) -> list[dict]:
        with self.Session() as s:
            rows = s.scalars(select(Event).order_by(Event.ts)).all()
            return [dict(r.data) for r in rows]

    def save_alerts(self, alerts: list[dict]) -> None:
        with self.Session() as s:
            for a in alerts:
                s.merge(Alert(id=a["id"], ts=_parse_ts(a["ts"]), rule_id=a["rule_id"],
                              title=a["title"], severity=a["severity"],
                              mitre=a.get("mitre", ""), host=a.get("host", ""),
                              risk=int(a.get("risk", 0)), status=a.get("status", "open"),
                              data=a))
            s.commit()

    def save_incidents(self, incidents: list[dict]) -> None:
        with self.Session() as s:
            for i in incidents:
                s.merge(Incident(id=i["id"], title=i.get("title", ""),
                                 risk=float(i.get("risk", 0)),
                                 status=i.get("status", "open"), data=i))
            s.commit()

    def audit(self, actor: str, action: str, detail: str) -> dict:
        with self.Session() as s:
            prev = s.scalar(select(AuditEntry.entry_hash)
                            .order_by(AuditEntry.id.desc()).limit(1)) or "GENESIS"
            ts = datetime.now(timezone.utc)
            ts_iso = ts.isoformat()
            h = hashlib.sha256(f"{prev}|{ts_iso}|{actor}|{action}|{detail}".encode()).hexdigest()
            s.add(AuditEntry(ts=ts, actor=actor, action=action, detail=detail,
                             target=ts_iso, prev_hash=prev, entry_hash=h))
            s.commit()
            return {"ts": ts_iso, "actor": actor, "action": action,
                    "detail": detail, "hash": h, "prev_hash": prev}

    def verify_audit(self) -> bool:
        # Chain check uses stored ts isoformat; entries written by audit()
        # above hash the same iso string, so recompute identically.
        with self.Session() as s:
            prev = "GENESIS"
            for r in s.scalars(select(AuditEntry).order_by(AuditEntry.id)):
                ts_iso = r.target or (r.ts.isoformat() if isinstance(r.ts, datetime) else str(r.ts))
                expect = hashlib.sha256(
                    f"{prev}|{ts_iso}|{r.actor}|{r.action}|{r.detail}".encode()).hexdigest()
                if expect != r.entry_hash or r.prev_hash != prev:
                    return False
                prev = r.entry_hash
            return True

    def counts(self) -> dict:
        with self.Session() as s:
            return {name: s.scalar(select(func.count()).select_from(model)) or 0
                    for name, model in (("events", Event), ("alerts", Alert),
                                        ("incidents", Incident), ("audit", AuditEntry))}
