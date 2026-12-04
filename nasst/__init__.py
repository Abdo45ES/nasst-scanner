"""NASST Scanner - network discovery, port scanning and vulnerability assessment."""
from __future__ import annotations

import logging
import secrets

import click
from flask import Flask, flash, g, jsonify, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect
from markupsafe import Markup, escape

from . import account, admin, auth, db, main, reports, scans, twofactor
from .config import VERSION, load_config
from .jobs import ScanManager
from .security import validate_password
from .sessions import load_current_user

csrf = CSRFProtect()

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(load_config(overrides))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if app.config["TRUST_PROXY"]:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    csrf.init_app(app)
    db.init_app(app)
    app.extensions["scan_manager"] = ScanManager(app.config)
    with app.app_context():
        _bootstrap_admin(app)

    for module in (auth, twofactor, main, scans, reports, account, admin):
        app.register_blueprint(module.bp)

    app.before_request(load_current_user)

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.is_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    _register_errors(app)
    _register_template_helpers(app)
    _register_cli(app)
    return app


def _bootstrap_admin(app) -> None:
    """Create the first administrator when the database has no users."""
    conn = db.get_db()
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        return
    cfg = app.config
    password, generated = cfg["ADMIN_PASSWORD"], False
    if not password or validate_password(password, cfg["ADMIN_USERNAME"], cfg["ADMIN_EMAIL"]):
        if password:
            app.logger.warning("ADMIN_PASSWORD does not meet the password policy; generating one instead.")
        password, generated = admin.temporary_password() + secrets.token_hex(2), True
    user_id, error = auth.create_user(conn, cfg["ADMIN_USERNAME"], cfg["ADMIN_EMAIL"], password,
                                      role="admin", must_change=generated)
    if error:
        raise RuntimeError(f"Could not create the first administrator: {error}")
    if generated:
        note = cfg["INSTANCE_DIR"] / "initial_admin_password.txt"
        note.write_text(
            f"username: {cfg['ADMIN_USERNAME']}\npassword: {password}\n\n"
            "You will be asked to choose a new password at first sign-in. Delete this file afterwards.\n",
            encoding="utf-8")
        try:
            note.chmod(0o600)
        except OSError:
            pass
        app.logger.warning("First administrator '%s' created. The one-time password is in %s",
                           cfg["ADMIN_USERNAME"], note)


def _register_errors(app) -> None:
    def wants_json() -> bool:
        return request.is_json or request.headers.get("X-Requested-With") == "fetch"

    def page(code: int, title: str, message: str):
        if wants_json():
            return jsonify(error=message), code
        return render_template("errors/error.html", code=code, title=title, message=message), code

    @app.errorhandler(CSRFError)
    def csrf_error(_error):
        if wants_json():
            return jsonify(error="This page has expired. Reload it and try again."), 400
        flash("That form had expired. Please try again.", "error")
        return redirect(request.referrer if request.referrer and request.referrer.startswith(request.host_url)
                        else url_for("main.index"))

    app.register_error_handler(403, lambda e: page(403, "No access", "Your account does not have access to this page."))
    app.register_error_handler(404, lambda e: page(404, "Page not found", "That page does not exist, or it belongs to someone else."))
    app.register_error_handler(405, lambda e: page(405, "Not allowed", "That action is not available here."))
    app.register_error_handler(413, lambda e: page(413, "Too large", "The submitted form is too large."))

    @app.errorhandler(500)
    def server_error(_error):
        return page(500, "Something went wrong", "The server hit an error. Details are in the server log.")


def _register_template_helpers(app) -> None:
    @app.template_filter("dt")
    def format_datetime(value, kind="datetime"):
        """Render a UTC timestamp; the browser converts it to local time."""
        if not value:
            return Markup('<span class="muted">-</span>')
        text = value.replace("T", " ").replace("Z", "")
        shown = text[:10] if kind == "date" else text[:16] + " UTC"
        return Markup(f'<time datetime="{escape(value)}" data-format="{escape(kind)}">{escape(shown)}</time>')

    @app.template_filter("filesize")
    def filesize(value):
        size = float(value or 0)
        for unit in ("bytes", "KB", "MB"):
            if size < 1024 or unit == "MB":
                return f"{size:.0f} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
            size /= 1024

    @app.template_filter("duration")
    def duration(seconds):
        seconds = int(float(seconds or 0))
        if seconds < 60:
            return f"{seconds} s"
        minutes, seconds = divmod(seconds, 60)
        return f"{minutes} min {seconds:02d} s"

    @app.template_global()
    def icon(name: str, cls: str = ""):
        href = url_for("static", filename="img/icons.svg") + "#" + name
        return Markup(f'<svg class="icon {escape(cls)}" aria-hidden="true"><use href="{escape(href)}"></use></svg>')

    @app.context_processor
    def inject():
        return {"current_user": g.get("user"), "app_version": VERSION,
                "registration_open": app.config["ALLOW_REGISTRATION"]}


def _register_cli(app) -> None:
    @app.cli.command("create-admin")
    @click.argument("username")
    @click.argument("email")
    @click.password_option()
    def create_admin(username, email, password):
        """Create an administrator account."""
        user_id, error = auth.create_user(db.get_db(), username, email, password, role="admin")
        click.echo(error or f"Administrator '{username}' created.")

    @app.cli.command("reset-password")
    @click.argument("username")
    @click.password_option()
    def reset_password(username, password):
        """Set a new password for an account and sign it out everywhere."""
        conn = db.get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user is None:
            raise click.ClickException("No such user.")
        error = validate_password(password, user["username"], user["email"])
        if error:
            raise click.ClickException(error)
        auth.set_password(conn, user["id"], password)
        conn.execute("UPDATE users SET is_active = 1 WHERE id = ?", (user["id"],))
        conn.commit()
        click.echo(f"Password for '{username}' changed.")

    @app.cli.command("disable-2fa")
    @click.argument("username")
    def disable_2fa(username):
        """Turn off two-factor authentication for an account (lost phone)."""
        conn = db.get_db()
        user = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if user is None:
            raise click.ClickException("No such user.")
        twofactor.disable(user["id"])
        click.echo(f"Two-factor authentication is off for '{username}'.")
