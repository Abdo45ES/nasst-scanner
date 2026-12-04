"""Saved PDF reports. Files are addressed by database id, never by a path from the browser."""
from __future__ import annotations

import re
import secrets
from pathlib import Path

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, send_file, url_for)

from .db import get_db, loads, now_str
from .pdf import build_report, encrypt_pdf
from .scans import TYPE_LABELS, export_name, get_scan
from .security import audit
from .sessions import login_required

bp = Blueprint("reports", __name__, url_prefix="/reports")

MIN_REPORT_PASSWORD = 8


def _user_dir(user_id: int) -> Path:
    directory = current_app.config["REPORTS_DIR"] / str(int(user_id))
    directory.mkdir(parents=True, exist_ok=True)
    try:
        directory.chmod(0o700)
    except OSError:
        pass
    return directory


def _get_report(report_id: str):
    if not re.fullmatch(r"[0-9a-f]{32}", report_id or ""):
        abort(404)
    row = get_db().execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
    if row is None or row["user_id"] != g.user["id"]:
        abort(404)
    return row


def delete_user_files(user_id: int) -> None:
    """Remove every report file of a user (used when an account is deleted)."""
    directory = current_app.config["REPORTS_DIR"] / str(int(user_id))
    if directory.is_dir():
        for path in directory.glob("*.pdf"):
            path.unlink(missing_ok=True)
        try:
            directory.rmdir()
        except OSError:
            pass


@bp.route("/")
@login_required
def index():
    rows = get_db().execute(
        "SELECT * FROM reports WHERE user_id = ? ORDER BY created_at DESC", (g.user["id"],)).fetchall()
    return render_template("reports/index.html", reports=rows, labels=TYPE_LABELS,
                           fresh=request.args.get("new", ""))


@bp.route("/create/<scan_id>", methods=["POST"])
@login_required
def create(scan_id):
    scan = get_scan(scan_id, owner_only=True)
    result = loads(scan["result"])
    if scan["status"] != "completed" or not result:
        abort(404)
    password = request.form.get("password") or ""
    protect = request.form.get("protect") == "on"
    if protect:
        if len(password) < MIN_REPORT_PASSWORD:
            flash(f"The report password must be at least {MIN_REPORT_PASSWORD} characters.", "error")
            return redirect(url_for("scans.detail", scan_id=scan_id))
        if password != (request.form.get("confirm_password") or ""):
            flash("The two report passwords do not match.", "error")
            return redirect(url_for("scans.detail", scan_id=scan_id))

    data = build_report(scan, result, g.user["username"], now_str().replace("T", " ").replace("Z", ""))
    if protect:
        data = encrypt_pdf(data, password)
    report_id = secrets.token_hex(16)
    path = _user_dir(g.user["id"]) / f"{report_id}.pdf"
    path.write_bytes(data)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    db = get_db()
    db.execute(
        "INSERT INTO reports (id, user_id, scan_id, scan_type, title, filename, encrypted, size, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (report_id, g.user["id"], scan["id"], scan["scan_type"],
         f"{TYPE_LABELS[scan['scan_type']]} of {scan['target']}"[:200],
         export_name(scan, "pdf"), int(protect), len(data), now_str()),
    )
    db.commit()
    audit("report.created", f"{'Password-protected ' if protect else ''}report for {scan['target'][:120]}")
    flash("Report saved." + (" It opens only with the password you set - keep it safe, it cannot be recovered."
                             if protect else ""), "success")
    return redirect(url_for("reports.index", new=report_id))


@bp.route("/<report_id>/download")
@login_required
def download(report_id):
    report = _get_report(report_id)
    path = _user_dir(g.user["id"]) / f"{report['id']}.pdf"
    if not path.is_file():
        flash("That report file is missing from the server.", "error")
        return redirect(url_for("reports.index"))
    inline = request.args.get("view") == "1"
    return send_file(path, mimetype="application/pdf", as_attachment=not inline,
                     download_name=report["filename"], max_age=0)


@bp.route("/<report_id>/delete", methods=["POST"])
@login_required
def delete(report_id):
    report = _get_report(report_id)
    (_user_dir(g.user["id"]) / f"{report['id']}.pdf").unlink(missing_ok=True)
    db = get_db()
    db.execute("DELETE FROM reports WHERE id = ?", (report["id"],))
    db.commit()
    audit("report.deleted", report["title"][:200])
    flash("Report deleted.", "success")
    return redirect(url_for("reports.index"))
