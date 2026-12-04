"""Server-side sessions, access-control decorators and sign-in rate limiting."""
from __future__ import annotations

from functools import wraps

from flask import (abort, current_app, flash, g, jsonify, redirect, request,
                   session, url_for)

from .db import future_str, get_db, now_str, parse_time, past_str, utcnow
from .security import client_ip, hash_token, is_safe_next, new_token

PENDING_2FA_SECONDS = 300


# ------------------------------------------------------------------------ sessions

def start_session(user) -> None:
    """Create a server-side session; the cookie only carries a random token."""
    db = get_db()
    token = new_token()
    hours = current_app.config["SESSION_HOURS"]
    db.execute(
        "INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, expires_at, ip, user_agent) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (hash_token(token), user["id"], now_str(), now_str(), future_str(hours=hours),
         client_ip(), (request.user_agent.string or "")[:200]),
    )
    db.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_str(), user["id"]))
    db.commit()
    session.clear()
    session["sid"] = token
    session.permanent = True


def end_session() -> None:
    token = session.get("sid")
    if token:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),))
        db.commit()
    session.clear()


def load_current_user() -> None:
    """Runs before every request."""
    g.user = None
    g.session_id = None
    token = session.get("sid")
    if not token:
        return
    db = get_db()
    row = db.execute(
        "SELECT s.id AS session_id, s.last_seen_at, s.expires_at, u.* FROM sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (hash_token(token),),
    ).fetchone()
    now = utcnow()
    idle_limit = current_app.config["SESSION_IDLE_MINUTES"] * 60
    last_seen = parse_time(row["last_seen_at"]) if row else None
    expires = parse_time(row["expires_at"]) if row else None
    expired = (
        row is None or not row["is_active"] or expires is None or expires <= now
        or last_seen is None or (now - last_seen).total_seconds() > idle_limit
    )
    if expired:
        if row is not None:
            db.execute("DELETE FROM sessions WHERE id = ?", (row["session_id"],))
            db.commit()
        session.clear()
        return
    # Status polling must not keep an unattended session alive forever.
    if request.endpoint != "scans.status" and (now - last_seen).total_seconds() > 60:
        db.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (now_str(), row["session_id"]))
        db.commit()
    g.user = row
    g.session_id = row["session_id"]


def _wants_json() -> bool:
    return request.is_json or request.accept_mimetypes.best == "application/json" \
        or request.headers.get("X-Requested-With") == "fetch"


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if _wants_json():
                return jsonify(error="Your session has ended. Sign in again."), 401
            target = request.full_path.rstrip("?") if request.method == "GET" else None
            return redirect(url_for("auth.login", next=target if is_safe_next(target) else None))
        if g.user["must_change_password"] and request.endpoint not in ("account.password", "auth.logout"):
            flash("Choose a new password before you continue.", "warning")
            return redirect(url_for("account.password"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


# ------------------------------------------------------------------- rate limiting

def is_locked(username: str, ip: str, kind: str = "password") -> bool:
    cfg = current_app.config
    since = past_str(minutes=cfg["LOGIN_WINDOW_MINUTES"])
    db = get_db()
    pair = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE success = 0 AND kind = ? AND created_at > ? "
        "AND username = ? AND ip = ?", (kind, since, username, ip)).fetchone()[0]
    by_ip = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE success = 0 AND created_at > ? AND ip = ?",
        (since, ip)).fetchone()[0]
    by_name = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE success = 0 AND kind = ? AND created_at > ? "
        "AND username = ?", (kind, since, username)).fetchone()[0]
    limit = cfg["LOGIN_MAX_FAILURES"]
    return pair >= limit or by_ip >= limit * 4 or by_name >= limit * 4


def record_attempt(username: str, ip: str, success: bool, kind: str = "password") -> None:
    db = get_db()
    db.execute(
        "INSERT INTO login_attempts (username, ip, kind, success, created_at) VALUES (?, ?, ?, ?, ?)",
        (username[:64], ip, kind, int(success), now_str()),
    )
    if success:
        # A successful sign-in clears the failure counter for this user and address.
        db.execute("DELETE FROM login_attempts WHERE success = 0 AND kind = ? AND username = ? AND ip = ?",
                   (kind, username, ip))
    db.commit()


def after_login_redirect(next_url: str | None = None):
    if is_safe_next(next_url):
        return redirect(next_url)
    return redirect(url_for("main.dashboard"))
