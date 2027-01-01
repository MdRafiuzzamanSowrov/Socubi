"""Auth/RBAC for production API. Reuses proven hash/role logic from
backend.prohori.advanced; storage is SQLAlchemy when DATABASE_URL is set,
otherwise the proven SQLite Auth class on the core Store."""
from __future__ import annotations

import hashlib
import secrets
import time

from sqlalchemy import func, select

from backend.prohori.advanced import ROLES, can, hash_password, verify_password
from backend.prohori.auth import LOCKOUT_SECONDS, MAX_FAILURES, SESSION_TTL

from .models import LoginAttempt, Session, User


class SqlAuth:
    def __init__(self, session_factory, audit=None):
        self.Session = session_factory
        self._audit = audit or (lambda *a: None)

    def create_user(self, username: str, password: str, role: str = "analyst") -> dict:
        if role not in ROLES:
            return {"error": f"unknown role {role}", "roles": sorted(ROLES)}
        if len(password) < 10:
            return {"error": "password must be at least 10 characters"}
        with self.Session() as s:
            if s.get(User, username):
                return {"error": "user already exists"}
            s.add(User(username=username, password_hash=hash_password(password), role=role))
            s.commit()
        self._audit("auth", "create_user", f"{username} role={role}")
        return {"created": username, "role": role}

    def _locked(self, s, username: str) -> bool:
        since = time.time() - LOCKOUT_SECONDS
        count = s.scalar(select(func.count()).select_from(LoginAttempt).where(
            LoginAttempt.username == username, LoginAttempt.success == 0,
            LoginAttempt.ts > since)) or 0
        return count >= MAX_FAILURES

    def login(self, username: str, password: str) -> dict:
        with self.Session() as s:
            if self._locked(s, username):
                return {"error": "account locked after repeated failures; try again in 5 minutes"}
            user = s.get(User, username)
            ok = bool(user) and verify_password(password, user.password_hash)
            s.add(LoginAttempt(username=username, ts=time.time(), success=1 if ok else 0))
            s.commit()
            if not ok:
                self._audit("auth", "login_failed", username)
                return {"error": "invalid username or password"}
            token = secrets.token_urlsafe(32)
            s.add(Session(token_hash=hashlib.sha256(token.encode()).hexdigest(),
                          username=username, expires=time.time() + SESSION_TTL))
            s.commit()
            role = user.role
        self._audit("auth", "login", username)
        return {"token": token, "username": username, "role": role,
                "expires_in_seconds": SESSION_TTL}

    def whoami(self, token: str) -> dict | None:
        if not token:
            return None
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self.Session() as s:
            sess = s.get(Session, token_hash)
            if not sess or sess.expires <= time.time():
                return None
            user = s.get(User, sess.username)
            return {"username": user.username, "role": user.role} if user else None

    def require(self, token: str, permission: str) -> dict | None:
        user = self.whoami(token)
        return user if user and can(user["role"], permission) else None
