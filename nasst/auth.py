"""Accounts: sign in, sign out, registration, password reset and access control."""
from __future__ import annotations

import sqlite3
import time

from flask import (Blueprint, current_app, flash, g, redirect, render_template,
                   request, session, url_for)

from . import twofactor
from .db import future_str, get_db, now_str
from .mailer import mail_configured, send_mail
from .security import (audit, client_ip, hash_password, hash_token, is_safe_next,
                       needs_rehash, new_token, validate_email, validate_password,
                       validate_username, verify_password)
from .sessions import (after_login_redirect, end_session, is_locked, record_attempt,
                       start_session)

bp = Blueprint("auth", __name__, url_prefix="/auth")


# --------------------------------------------------------------------------- users

def create_user(db, username: str, email: str, password: str, role: str = "user",
                must_change: bool = False):
    """Create an account. Returns (user_id, None) or (None, error message)."""
    username, email = (username or "").strip(), (email or "").strip().lower()
    error = (validate_username(username) or validate_email(email)
             or validate_password(password or "", username, email))
    if role not in ("admin", "user"):
        error = error or "Unknown role."
    if error:
        return None, error
    try:
        cursor = db.execute(
            "INSERT INTO users (username, email, password_hash, role, must_change_password, "
            "created_at, password_changed_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (username, email, hash_password(password), role, int(must_change), now_str(), now_str()),
        )
        db.commit()
        return cursor.lastrowid, None
    except sqlite3.IntegrityError:
        db.rollback()
        return None, "That username or email is already in use."
    except Exception as exc:  # sqlcipher raises its own IntegrityError class
        db.rollback()
        if "UNIQUE" in str(exc).upper():
            return None, "That username or email is already in use."
        raise


def set_password(db, user_id: int, password: str, must_change: bool = False, keep_session: int | None = None):
    """Change a password and sign the user out everywhere else."""
    db.execute(
        "UPDATE users SET password_hash = ?, must_change_password = ?, password_changed_at = ? WHERE id = ?",
        (hash_password(password), int(must_change), now_str(), user_id),
    )
    if keep_session is None:
        db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    else:
        db.execute("DELETE FROM sessions WHERE user_id = ? AND id != ?", (user_id, keep_session))
    db.execute("DELETE FROM tokens WHERE user_id = ?", (user_id,))
    db.commit()


# -------------------------------------------------------------------------- routes

@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("main.dashboard"))
    next_url = request.values.get("next", "")
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ip = client_ip()
        if not username or not password:
            flash("Enter your username and password.", "error")
        elif is_locked(username, ip):
            audit("login.locked", f"Sign-in blocked for '{username[:32]}'", username=username[:32])
            flash("Too many failed attempts. Wait 15 minutes and try again.", "error")
        else:
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE username = ? OR email = ?",
                              (username, username.lower())).fetchone()
            valid = verify_password(user["password_hash"] if user else None, password)
            if valid and user["is_active"]:
                record_attempt(username, ip, True)
                if needs_rehash(user["password_hash"]):
                    db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                               (hash_password(password), user["id"]))
                    db.commit()
                if twofactor.is_enabled(user["id"]):
                    session.clear()
                    session["pending_2fa"] = {
                        "uid": user["id"], "ts": int(time.time()),
                        "next": next_url if is_safe_next(next_url) else "",
                    }
                    return redirect(url_for("two_factor.verify"))
                start_session(user)
                audit("login.success", "Signed in", user=user)
                return after_login_redirect(next_url)
            record_attempt(username, ip, False)
            audit("login.failed", f"Failed sign-in for '{username[:32]}'", username=username[:32])
            flash("Incorrect username or password.", "error")
    return render_template("auth/login.html", next_url=next_url if is_safe_next(next_url) else "")


@bp.route("/logout", methods=["POST"])
def logout():
    if g.user is not None:
        audit("logout", "Signed out")
    end_session()
    flash("You have signed out.", "success")
    return redirect(url_for("auth.login"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("main.dashboard"))
    if not current_app.config["ALLOW_REGISTRATION"]:
        flash("Registration is closed. Ask an administrator for an account.", "info")
        return redirect(url_for("auth.login"))
    form = {"username": "", "email": ""}
    if request.method == "POST":
        form["username"] = (request.form.get("username") or "").strip()
        form["email"] = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        if password != (request.form.get("confirm_password") or ""):
            flash("The two passwords do not match.", "error")
        else:
            user_id, error = create_user(get_db(), form["username"], form["email"], password)
            if error:
                flash(error, "error")
            else:
                audit("user.registered", f"Account '{form['username']}' created", username=form["username"])
                flash("Account created. Sign in to continue.", "success")
                return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form)


@bp.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        ip = client_ip()
        if not is_locked(email or "-", ip, "reset") and not validate_email(email):
            record_attempt(email, ip, False, "reset")  # counts requests, limits abuse
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE email = ? AND is_active = 1", (email,)).fetchone()
            if user:
                token = new_token()
                db.execute("DELETE FROM tokens WHERE user_id = ? AND purpose = 'reset'", (user["id"],))
                db.execute(
                    "INSERT INTO tokens (user_id, purpose, token_hash, expires_at) VALUES (?, 'reset', ?, ?)",
                    (user["id"], hash_token(token), future_str(hours=1)),
                )
                db.commit()
                link = url_for("auth.reset", token=token, _external=True)
                audit("password.reset_requested", "Password reset requested", user=user)
                if mail_configured():
                    send_mail(
                        user["email"], "NASST Scanner - reset your password",
                        "A password reset was requested for your NASST Scanner account.\n\n"
                        f"Open this link within one hour to choose a new password:\n{link}\n\n"
                        "If you did not ask for this, you can ignore this message.",
                    )
                else:
                    current_app.logger.warning(
                        "SMTP is not configured. Password reset link for '%s': %s", user["username"], link)
        # Same answer whether or not the address exists.
        flash("If that address belongs to an account, a reset link is on its way.", "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/forgot.html", mail_ready=mail_configured())


@bp.route("/reset/<token>", methods=["GET", "POST"])
def reset(token):
    db = get_db()
    row = db.execute(
        "SELECT t.id AS token_id, u.* FROM tokens t JOIN users u ON u.id = t.user_id "
        "WHERE t.token_hash = ? AND t.purpose = 'reset' AND t.used_at IS NULL AND t.expires_at > ?",
        (hash_token(token), now_str()),
    ).fetchone()
    if row is None or not row["is_active"]:
        flash("That reset link is invalid or has expired. Request a new one.", "error")
        return redirect(url_for("auth.forgot"))
    if request.method == "POST":
        password = request.form.get("password") or ""
        error = validate_password(password, row["username"], row["email"])
        if password != (request.form.get("confirm_password") or ""):
            error = "The two passwords do not match."
        if error:
            flash(error, "error")
        else:
            set_password(db, row["id"], password)
            audit("password.reset", "Password reset with an e-mail link", user=row)
            session.clear()
            flash("Password changed. Sign in with your new password.", "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/reset.html", token=token)
