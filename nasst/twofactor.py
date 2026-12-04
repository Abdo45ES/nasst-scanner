"""Two-factor authentication: authenticator-app codes (TOTP) and backup codes."""
from __future__ import annotations

import base64
import io
import secrets
import time

import pyotp
import qrcode
import qrcode.image.svg
from flask import (Blueprint, flash, g, redirect, render_template, request,
                   session, url_for)

from .db import get_db, now_str
from .security import (audit, client_ip, decrypt_secret, encrypt_secret, keyed_hash,
                       verify_password)
from .sessions import (PENDING_2FA_SECONDS, after_login_redirect, is_locked,
                       login_required, record_attempt, start_session)

bp = Blueprint("two_factor", __name__, url_prefix="/2fa")

ISSUER = "NASST Scanner"
BACKUP_CODE_COUNT = 10
BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no look-alike characters


# ------------------------------------------------------------------------- helpers

def is_enabled(user_id: int) -> bool:
    row = get_db().execute("SELECT enabled FROM two_factor WHERE user_id = ?", (user_id,)).fetchone()
    return bool(row and row["enabled"])


def _secret_for(user_id: int) -> str | None:
    row = get_db().execute("SELECT secret_enc FROM two_factor WHERE user_id = ?", (user_id,)).fetchone()
    return decrypt_secret(row["secret_enc"]) if row else None


def pending_secret(user_id: int) -> str:
    """Return the not-yet-confirmed secret for setup, creating one if needed."""
    db = get_db()
    row = db.execute("SELECT secret_enc, enabled FROM two_factor WHERE user_id = ?", (user_id,)).fetchone()
    if row and not row["enabled"]:
        secret = decrypt_secret(row["secret_enc"])
        if secret:
            return secret
    secret = pyotp.random_base32()
    db.execute(
        "INSERT INTO two_factor (user_id, secret_enc, enabled, last_step, created_at) VALUES (?, ?, 0, 0, ?) "
        "ON CONFLICT(user_id) DO UPDATE SET secret_enc = excluded.secret_enc, enabled = 0, last_step = 0",
        (user_id, encrypt_secret(secret), now_str()),
    )
    db.commit()
    return secret


def verify_totp(user_id: int, code: str) -> bool:
    """Check a 6-digit code, allowing one step of clock drift and refusing reuse."""
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    secret = _secret_for(user_id)
    if len(code) != 6 or not secret:
        return False
    db = get_db()
    last_step = db.execute("SELECT last_step FROM two_factor WHERE user_id = ?", (user_id,)).fetchone()["last_step"]
    totp = pyotp.TOTP(secret)
    current = int(time.time()) // 30
    for step in (current - 1, current, current + 1):
        if step > last_step and secrets.compare_digest(totp.at(step * 30), code):
            db.execute("UPDATE two_factor SET last_step = ? WHERE user_id = ?", (step, user_id))
            db.commit()
            return True
    return False


def _normalise_backup(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def verify_backup_code(user_id: int, code: str) -> bool:
    code = _normalise_backup(code)
    if len(code) != 10:
        return False
    db = get_db()
    cursor = db.execute(
        "UPDATE backup_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
        (now_str(), user_id, keyed_hash(code)),
    )
    db.commit()
    return cursor.rowcount == 1


def generate_backup_codes(user_id: int) -> list[str]:
    db = get_db()
    codes = ["".join(secrets.choice(BACKUP_ALPHABET) for _ in range(10)) for _ in range(BACKUP_CODE_COUNT)]
    db.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
    db.executemany("INSERT INTO backup_codes (user_id, code_hash) VALUES (?, ?)",
                   [(user_id, keyed_hash(code)) for code in codes])
    db.commit()
    return [f"{code[:5]}-{code[5:]}" for code in codes]


def backup_codes_left(user_id: int) -> int:
    return get_db().execute(
        "SELECT COUNT(*) FROM backup_codes WHERE user_id = ? AND used_at IS NULL", (user_id,)).fetchone()[0]


def disable(user_id: int) -> None:
    db = get_db()
    db.execute("DELETE FROM two_factor WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
    db.commit()


def qr_data_uri(username: str, secret: str) -> str:
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=10, border=2)
    buffer = io.BytesIO()
    image.save(buffer)
    return "data:image/svg+xml;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


# -------------------------------------------------------------------------- routes

def _pending_user():
    """The user who passed the password step and still owes a second factor."""
    pending = session.get("pending_2fa")
    if not pending or time.time() - pending.get("ts", 0) > PENDING_2FA_SECONDS:
        session.pop("pending_2fa", None)
        return None, None
    user = get_db().execute("SELECT * FROM users WHERE id = ? AND is_active = 1", (pending["uid"],)).fetchone()
    return user, pending


@bp.route("/verify", methods=["GET", "POST"])
def verify():
    if g.user is not None:
        return redirect(url_for("main.dashboard"))
    user, pending = _pending_user()
    if user is None:
        flash("Sign in again to continue.", "info")
        return redirect(url_for("auth.login"))
    use_backup = request.values.get("method") == "backup"
    if request.method == "POST":
        ip = client_ip()
        code = request.form.get("code") or ""
        if is_locked(user["username"], ip, "2fa"):
            session.pop("pending_2fa", None)
            audit("2fa.locked", "Too many wrong verification codes", user=user)
            flash("Too many wrong codes. Wait 15 minutes and sign in again.", "error")
            return redirect(url_for("auth.login"))
        ok = verify_backup_code(user["id"], code) if use_backup else verify_totp(user["id"], code)
        record_attempt(user["username"], ip, ok, "2fa")
        if ok:
            next_url = pending.get("next")
            start_session(user)
            audit("login.success", "Signed in with " + ("a backup code" if use_backup else "2FA"), user=user)
            if use_backup:
                flash(f"Backup code accepted. You have {backup_codes_left(user['id'])} left.", "warning")
            return after_login_redirect(next_url)
        audit("2fa.failed", "Wrong verification code", user=user)
        flash("That code is not valid. Check it and try again.", "error")
    return render_template("auth/verify_2fa.html", use_backup=use_backup)


@bp.route("/setup", methods=["GET", "POST"])
@login_required
def setup():
    user = g.user
    if is_enabled(user["id"]):
        flash("Two-factor authentication is already on.", "info")
        return redirect(url_for("account.index"))
    secret = pending_secret(user["id"])
    if request.method == "POST":
        if verify_totp(user["id"], request.form.get("code") or ""):
            db = get_db()
            db.execute("UPDATE two_factor SET enabled = 1 WHERE user_id = ?", (user["id"],))
            db.commit()
            codes = generate_backup_codes(user["id"])
            audit("2fa.enabled", "Two-factor authentication turned on")
            return render_template("account/backup_codes.html", codes=codes, first_time=True)
        flash("That code is not valid. Check your authenticator app and try again.", "error")
    grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    return render_template("account/setup_2fa.html", qr=qr_data_uri(user["username"], secret),
                           secret=grouped)


@bp.route("/backup-codes", methods=["POST"])
@login_required
def regenerate_backup_codes():
    user = g.user
    if not is_enabled(user["id"]):
        return redirect(url_for("account.index"))
    if not verify_password(user["password_hash"], request.form.get("password") or ""):
        flash("Incorrect password. Backup codes were not changed.", "error")
        return redirect(url_for("account.index"))
    codes = generate_backup_codes(user["id"])
    audit("2fa.backup_codes", "New backup codes generated")
    return render_template("account/backup_codes.html", codes=codes, first_time=False)


@bp.route("/disable", methods=["POST"])
@login_required
def disable_route():
    user = g.user
    if not verify_password(user["password_hash"], request.form.get("password") or ""):
        flash("Incorrect password. Two-factor authentication is still on.", "error")
    else:
        disable(user["id"])
        audit("2fa.disabled", "Two-factor authentication turned off")
        flash("Two-factor authentication is off.", "warning")
    return redirect(url_for("account.index"))
