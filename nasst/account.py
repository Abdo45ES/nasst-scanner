"""The signed-in user's own settings: password, two-factor, active sessions."""
from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from . import twofactor
from .auth import set_password
from .db import get_db
from .security import audit, validate_password, verify_password
from .sessions import login_required

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.route("/")
@login_required
def index():
    db = get_db()
    sessions = db.execute(
        "SELECT id, created_at, last_seen_at, ip, user_agent FROM sessions WHERE user_id = ? "
        "ORDER BY last_seen_at DESC", (g.user["id"],)).fetchall()
    return render_template(
        "account/index.html", sessions=sessions, current_session=g.session_id,
        two_factor_on=twofactor.is_enabled(g.user["id"]),
        backup_left=twofactor.backup_codes_left(g.user["id"]))


@bp.route("/password", methods=["GET", "POST"])
@login_required
def password():
    if request.method == "POST":
        current = request.form.get("current_password") or ""
        new = request.form.get("password") or ""
        error = None
        if not verify_password(g.user["password_hash"], current):
            error = "Your current password is incorrect."
        elif new != (request.form.get("confirm_password") or ""):
            error = "The two new passwords do not match."
        elif new == current:
            error = "Choose a password you have not used here before."
        else:
            error = validate_password(new, g.user["username"], g.user["email"])
        if error:
            flash(error, "error")
        else:
            set_password(get_db(), g.user["id"], new, keep_session=g.session_id)
            audit("password.changed", "Password changed")
            flash("Password changed. Other devices have been signed out.", "success")
            return redirect(url_for("account.index"))
    return render_template("account/password.html", forced=bool(g.user["must_change_password"]))


@bp.route("/sessions/<int:session_id>/revoke", methods=["POST"])
@login_required
def revoke_session(session_id):
    db = get_db()
    db.execute("DELETE FROM sessions WHERE id = ? AND user_id = ? AND id != ?",
               (session_id, g.user["id"], g.session_id))
    db.commit()
    flash("That device has been signed out.", "success")
    return redirect(url_for("account.index"))


@bp.route("/sessions/revoke-others", methods=["POST"])
@login_required
def revoke_others():
    db = get_db()
    db.execute("DELETE FROM sessions WHERE user_id = ? AND id != ?", (g.user["id"], g.session_id))
    db.commit()
    audit("sessions.revoked", "Signed out all other devices")
    flash("All other devices have been signed out.", "success")
    return redirect(url_for("account.index"))
