"""Copy existing SQLite PROHORI data into PostgreSQL (DATABASE_URL).

Usage: DATABASE_URL=postgresql+psycopg://... python -m production.migrate_sqlite_to_pg [sqlite_path]
Idempotent: existing event ids are skipped, alerts/incidents merged.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from production.api.repository import SqlRepository  # noqa: E402


def main() -> None:
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        raise SystemExit("set DATABASE_URL first")
    sqlite_path = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "data" / "prohori.db")
    repo = SqlRepository(database_url)
    db = sqlite3.connect(sqlite_path)
    db.row_factory = sqlite3.Row
    events = [json.loads(r["data"]) for r in db.execute("SELECT data FROM events")]
    alerts = [json.loads(r["data"]) for r in db.execute("SELECT data FROM alerts")]
    incidents = [json.loads(r["data"]) for r in db.execute("SELECT data FROM incidents")]
    added = repo.add_events(events)
    repo.save_alerts(alerts)
    repo.save_incidents(incidents)
    for r in db.execute("SELECT actor, action, detail FROM audit ORDER BY seq"):
        repo.audit(r["actor"], r["action"], r["detail"])
    print(json.dumps({"events_added": added, "events_total": len(events),
                      "alerts": len(alerts), "incidents": len(incidents),
                      "counts": repo.counts(),
                      "audit_chain_valid": repo.verify_audit()}, indent=2))


if __name__ == "__main__":
    main()
