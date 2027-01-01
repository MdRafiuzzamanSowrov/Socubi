"""Login, hashed session tokens, brute-force lockout, analyst notes."""
from __future__ import annotations

import hashlib
import secrets
import time

from .advanced import ROLES, can, hash_password, verify_password
from .core import now_iso

MAX_FAILURES = 5
LOCKOUT_SECONDS = 300
SESSION_TTL = 8 * 3600


class Auth:
    def __init__(self, store):
        self.store = store
        store.db.executescript("""
        CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, password_hash TEXT, role TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, username TEXT, expires REAL);
        CREATE TABLE IF NOT EXISTS login_attempts(username TEXT, ts REAL, success INTEGER);
        CREATE TABLE IF NOT EXISTS notes(id TEXT PRIMARY KEY, incident_id TEXT, author TEXT,
          text TEXT, ts TEXT);
        """)
        store.db.commit()

    def create_user(self, username: str, password: str, role: str = "analyst") -> dict:
        if role not in ROLES:
            return {"error": f"unknown role {role}", "roles": sorted(ROLES)}
        if len(password) < 10:
            return {"error": "password must be at least 10 characters"}
        try:
            self.store.db.execute("INSERT INTO users VALUES(?,?,?)",
                                  (username, hash_password(password), role))
            self.store.db.commit()
        except Exception:
            return {"error": "user already exists"}
        self.store.audit("auth", "create_user", f"{username} role={role}")
        return {"created": username, "role": role}

    def _locked(self, username: str) -> bool:
        since = time.time() - LOCKOUT_SECONDS
        row = self.store.db.execute(
            "SELECT COUNT(*) c FROM login_attempts WHERE username=? AND success=0 AND ts>?",
            (username, since)).fetchone()
        return row["c"] >= MAX_FAILURES

    def login(self, username: str, password: str) -> dict:
        if self._locked(username):
            return {"error": "account locked after repeated failures; try again in 5 minutes"}
        row = self.store.db.execute(
            "SELECT * FROM users WHERE username=?", (username,)).fetchone()
        ok = bool(row) and verify_password(password, row["password_hash"])
        self.store.db.execute("INSERT INTO login_attempts VALUES(?,?,?)",
                              (username, time.time(), 1 if ok else 0))
        self.store.db.commit()
        if not ok:
            self.store.audit("auth", "login_failed", username)
            return {"error": "invalid username or password"}
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        self.store.db.execute("INSERT INTO sessions VALUES(?,?,?)",
                              (token_hash, username, time.time() + SESSION_TTL))
        self.store.db.commit()
        self.store.audit("auth", "login", username)
        return {"token": token, "username": username, "role": row["role"],
                "expires_in_seconds": SESSION_TTL}

    def whoami(self, token: str) -> dict | None:
        if not token:
            return None
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        row = self.store.db.execute(
            "SELECT s.username, u.role FROM sessions s JOIN users u ON u.username=s.username "
            "WHERE s.token_hash=? AND s.expires>?", (token_hash, time.time())).fetchone()
        return dict(row) if row else None

    def require(self, token: str, permission: str) -> dict | None:
        user = self.whoami(token)
        return user if user and can(user["role"], permission) else None

    def add_note(self, incident_id: str, author: str, text: str) -> dict:
        note = {"id": "note_" + secrets.token_hex(6), "incident_id": incident_id,
                "author": author, "text": text, "ts": now_iso()}
        self.store.db.execute("INSERT INTO notes VALUES(?,?,?,?,?)",
                              (note["id"], incident_id, author, text, note["ts"]))
        self.store.db.commit()
        self.store.audit(author, "note", incident_id)
        return note

    def notes(self, incident_id: str) -> list[dict]:
        return [dict(r) for r in self.store.db.execute(
            "SELECT * FROM notes WHERE incident_id=? ORDER BY ts", (incident_id,))]

    def timeline(self, incident: dict, alerts: list[dict]) -> list[dict]:
        items = [{"ts": a["ts"], "kind": "alert", "text": f"{a['title']} ({a['mitre']}) risk {a['risk']}"}
                 for a in alerts if a["id"] in incident.get("alert_ids", [])]
        items += [{"ts": n["ts"], "kind": "note", "text": f"{n['author']}: {n['text']}"}
                  for n in self.notes(incident["id"])]
        return sorted(items, key=lambda x: x["ts"])
