"""Administration: users, audit log, everyone's scans."""
from __future__ import annotations

import secrets
import string

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, url_for)

from . import twofactor
from .auth import create_user, set_password
from .db import get_db, loads, past_str
from .reports import delete_user_files
from .scanner.nmap_runner import nmap_info
from .scans import TYPE_LABELS
from .security import audit, validate_email
from .sessions import admin_required

bp = Blueprint("admin", __name__, url_prefix="/admin")
PAGE_SIZE = 50


def temporary_password() -> str:
    alphabet = string.ascii_letters + string.digits
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(14)) + secrets.choice("!@#$%*-_")
        if any(c.islower() for c in value) and any(c.isupper() for c in value) and any(c.isdigit() for c in value):
            return value


def _admin_count(db) -> int:
    return db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1").fetchone()[0]


def _target_user(db):
    user = db.execute("SELECT * FROM users WHERE id = ?", (request.form.get("user_id", type=int),)).fetchone()
    if user is None:
        abort(404)
    return user


@bp.route("/")
@admin_required
def overview():
    db = get_db()
    one = lambda query, *params: db.execute(query, params).fetchone()[0]  # noqa: E731
    users = one("SELECT COUNT(*) FROM users")
    stats = {
        "users": users,
        "active_users": one("SELECT COUNT(*) FROM users WHERE is_active = 1"),
        "with_2fa": one("SELECT COUNT(*) FROM two_factor WHERE enabled = 1"),
        "scans": one("SELECT COUNT(*) FROM scans"),
        "scans_running": one("SELECT COUNT(*) FROM scans WHERE status IN ('queued', 'running')"),
        "scans_week": one("SELECT COUNT(*) FROM scans WHERE created_at > ?", past_str(days=7)),
        "failed_logins": one("SELECT COUNT(*) FROM login_attempts WHERE success = 0 AND kind = 'password' "
                             "AND created_at > ?", past_str(hours=24)),
        "sessions": one("SELECT COUNT(*) FROM sessions"),
        "reports": one("SELECT COUNT(*) FROM reports"),
    }
    recent_events = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 10").fetchall()
    cfg = current_app.config
    settings = [
        ("Scan scope", "Private networks only" if cfg["SCAN_SCOPE"] == "private" else "Any address"),
        ("Extra allowed networks", ", ".join(str(n) for n in cfg["SCAN_ALLOWLIST"]) or "None"),
        ("Largest scan", f"{cfg['MAX_SCAN_HOSTS']:,} addresses"),
        ("Scans at once", cfg["MAX_CONCURRENT_SCANS"]),
        ("Scan time limit", f"{cfg['SCAN_TIMEOUT'] // 60} minutes"),
        ("Self-registration", "Open" if cfg["ALLOW_REGISTRATION"] else "Closed"),
        ("CVE lookup", ("On" + (" (API key set)" if cfg["NVD_API_KEY"] else " (no API key: slower)"))
         if cfg["CVE_LOOKUP"] else "Off"),
        ("E-mail", "Configured" if cfg["SMTP_HOST"] else "Not configured"),
        ("Database encryption", "SQLCipher" if cfg["DB_ENCRYPTION_KEY"] else "Off"),
    ]
    return render_template("admin/overview.html", stats=stats, events=recent_events,
                           nmap=nmap_info(cfg), settings=settings)


@bp.route("/users")
@admin_required
def users():
    rows = get_db().execute(
        "SELECT u.*, COALESCE(t.enabled, 0) AS two_factor, "
        "(SELECT COUNT(*) FROM scans s WHERE s.user_id = u.id) AS scan_count "
        "FROM users u LEFT JOIN two_factor t ON t.user_id = u.id ORDER BY u.created_at").fetchall()
    return render_template("admin/users.html", users=rows)


@bp.route("/users/create", methods=["POST"])
@admin_required
def create():
    password = temporary_password()
    username = (request.form.get("username") or "").strip()
    role = request.form.get("role", "user")
    user_id, error = create_user(get_db(), username, request.form.get("email") or "", password,
                                 role=role, must_change=True)
    if error:
        flash(error, "error")
    else:
        audit("admin.user_created", f"Created {role} account '{username}'")
        flash(f"Account '{username}' created. Temporary password: {password} - it is shown only once, "
              "and the user must change it at first sign-in.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/update", methods=["POST"])
@admin_required
def update():
    db = get_db()
    user = _target_user(db)
    email = (request.form.get("email") or "").strip().lower()
    role = request.form.get("role", user["role"])
    active = 1 if request.form.get("is_active") == "on" else 0
    error = validate_email(email)
    if role not in ("admin", "user"):
        error = "Unknown role."
    losing_admin = user["role"] == "admin" and user["is_active"] and (role != "admin" or not active)
    if losing_admin and _admin_count(db) <= 1:
        error = "This is the only active administrator. Promote someone else first."
    if user["id"] == g.user["id"] and (role != "admin" or not active):
        error = "You cannot remove your own administrator access."
    if error:
        flash(error, "error")
        return redirect(url_for("admin.users"))
    try:
        db.execute("UPDATE users SET email = ?, role = ?, is_active = ? WHERE id = ?",
                   (email, role, active, user["id"]))
        if not active:
            db.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        db.commit()
    except Exception as exc:  # sqlite3 / sqlcipher IntegrityError
        db.rollback()
        if "UNIQUE" not in str(exc).upper():
            raise
        flash("That email address is already used by another account.", "error")
        return redirect(url_for("admin.users"))
    audit("admin.user_updated", f"Updated '{user['username']}': role {role}, {'active' if active else 'disabled'}")
    flash(f"Account '{user['username']}' updated.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/reset-password", methods=["POST"])
@admin_required
def reset_password():
    db = get_db()
    user = _target_user(db)
    password = temporary_password()
    set_password(db, user["id"], password, must_change=True,
                 keep_session=g.session_id if user["id"] == g.user["id"] else None)
    audit("admin.password_reset", f"Reset the password of '{user['username']}'")
    flash(f"Temporary password for '{user['username']}': {password} - it is shown only once.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/reset-2fa", methods=["POST"])
@admin_required
def reset_two_factor():
    db = get_db()
    user = _target_user(db)
    twofactor.disable(user["id"])
    audit("admin.2fa_reset", f"Turned off two-factor authentication for '{user['username']}'")
    flash(f"Two-factor authentication is off for '{user['username']}'.", "warning")
    return redirect(url_for("admin.users"))


@bp.route("/users/delete", methods=["POST"])
@admin_required
def delete():
    db = get_db()
    user = _target_user(db)
    if user["id"] == g.user["id"]:
        flash("You cannot delete your own account.", "error")
    elif user["role"] == "admin" and user["is_active"] and _admin_count(db) <= 1:
        flash("This is the only active administrator and cannot be deleted.", "error")
    else:
        active = db.execute("SELECT id FROM scans WHERE user_id = ? AND status IN ('queued', 'running')",
                            (user["id"],)).fetchall()
        for scan in active:
            current_app.extensions["scan_manager"].cancel(db, scan["id"])
        delete_user_files(user["id"])
        db.execute("DELETE FROM users WHERE id = ?", (user["id"],))
        db.commit()
        audit("admin.user_deleted", f"Deleted account '{user['username']}' with its scans and reports")
        flash(f"Account '{user['username']}' deleted.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@admin_required
def audit_log():
    db = get_db()
    page = max(1, request.args.get("page", 1, type=int))
    query = (request.args.get("q") or "").strip()[:60]
    where, params = "", []
    if query:
        where = "WHERE username LIKE ? OR action LIKE ? OR detail LIKE ? OR ip LIKE ?"
        params = [f"%{query}%"] * 4
    total = db.execute(f"SELECT COUNT(*) FROM audit_log {where}", params).fetchone()[0]
    rows = db.execute(f"SELECT * FROM audit_log {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                      params + [PAGE_SIZE, (page - 1) * PAGE_SIZE]).fetchall()
    return render_template("admin/audit.html", events=rows, total=total, page=page,
                           pages=max(1, -(-total // PAGE_SIZE)), query=query)


@bp.route("/scans")
@admin_required
def scans():
    db = get_db()
    page = max(1, request.args.get("page", 1, type=int))
    total = db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    rows = db.execute(
        "SELECT s.id, s.scan_type, s.target, s.status, s.progress, s.created_at, s.finished_at, s.summary, "
        "u.username FROM scans s JOIN users u ON u.id = s.user_id ORDER BY s.created_at DESC LIMIT ? OFFSET ?",
        (PAGE_SIZE, (page - 1) * PAGE_SIZE)).fetchall()
    return render_template("admin/scans.html", scans=rows, total=total, page=page,
                           pages=max(1, -(-total // PAGE_SIZE)), labels=TYPE_LABELS, loads=loads)
