"""Scan pages: start a scan, watch it, read the results, export them."""
from __future__ import annotations

import csv
import io
import json
import re

from flask import (Blueprint, Response, abort, current_app, flash, g, jsonify,
                   redirect, render_template, request, url_for)

from .db import get_db, loads
from .jobs import ScanLimitError
from .scanner.nmap_runner import nmap_info
from .scanner.ports import SCAN_TYPES
from .scanner.targets import PORT_PRESETS, TargetError
from .security import audit
from .sessions import login_required

bp = Blueprint("scans", __name__)

TYPE_LABELS = {"network": "Network discovery", "port": "Port scan", "vulnerability": "Vulnerability scan"}
FORM_TEMPLATES = {"network": "scans/network.html", "port": "scans/ports.html",
                  "vulnerability": "scans/vulnerability.html"}
PAGE_SIZE = 20


def manager():
    return current_app.extensions["scan_manager"]


def get_scan(scan_id: str, owner_only: bool = False):
    if not re.fullmatch(r"[0-9a-f]{32}", scan_id or ""):
        abort(404)
    row = get_db().execute(
        "SELECT s.*, u.username AS owner FROM scans s JOIN users u ON u.id = s.user_id WHERE s.id = ?",
        (scan_id,)).fetchone()
    if row is None:
        abort(404)
    if row["user_id"] != g.user["id"] and (owner_only or g.user["role"] != "admin"):
        abort(404)  # do not reveal that someone else's scan exists
    return row


def _form_context(scan_type: str, form: dict | None = None) -> dict:
    recent = get_db().execute(
        "SELECT id, target, status, created_at, summary FROM scans WHERE user_id = ? AND scan_type = ? "
        "ORDER BY created_at DESC LIMIT 5", (g.user["id"], scan_type)).fetchall()
    cfg = current_app.config
    return {
        "form": form or {}, "recent": recent, "nmap": nmap_info(cfg),
        "presets": PORT_PRESETS, "scan_types": SCAN_TYPES,
        "scope_private": cfg["SCAN_SCOPE"] == "private", "max_hosts": cfg["MAX_SCAN_HOSTS"],
        "cve_enabled": cfg["CVE_LOOKUP"], "loads": loads,
    }


def _options_from_form(scan_type: str, form) -> dict:
    checked = lambda name: form.get(name) in ("on", "1", "true")  # noqa: E731
    if scan_type == "network":
        return {"mode": "detailed" if form.get("mode") == "detailed" else "quick"}
    options = {
        "ports": form.get("ports", "top100"),
        "custom_ports": (form.get("custom_ports") or "").strip()[:400],
        "skip_ping": checked("skip_ping"),
    }
    if scan_type == "port":
        options.update(
            scan_type=form.get("scan_type", "connect"),
            timing=form.get("timing", "fast"),
            service_detection=checked("service_detection"),
            os_detection=checked("os_detection"),
        )
        if options["scan_type"] not in SCAN_TYPES:
            raise TargetError("Unknown scan type.")
    else:
        options["cve_lookup"] = checked("cve_lookup")
    return options


def _scan_page(scan_type: str):
    if request.method == "POST":
        form = request.form
        target = (form.get("target") or "").strip()
        try:
            if form.get("authorised") != "on":
                raise TargetError("Confirm that you are authorised to scan this target.")
            options = _options_from_form(scan_type, form)
            scan_id = manager().submit(get_db(), g.user["id"], scan_type, target, options)
        except (TargetError, ScanLimitError) as exc:
            flash(str(exc), "error")
            return render_template(FORM_TEMPLATES[scan_type], **_form_context(scan_type, form)), 400
        audit("scan.started", f"{TYPE_LABELS[scan_type]} of {target[:120]}")
        return redirect(url_for("scans.detail", scan_id=scan_id))
    prefill = {"target": request.args.get("target", "")[:200]}
    return render_template(FORM_TEMPLATES[scan_type], **_form_context(scan_type, prefill))


@bp.route("/scan/network", methods=["GET", "POST"])
@login_required
def network():
    return _scan_page("network")


@bp.route("/scan/ports", methods=["GET", "POST"])
@login_required
def ports():
    return _scan_page("port")


@bp.route("/scan/vulnerability", methods=["GET", "POST"])
@login_required
def vulnerability():
    return _scan_page("vulnerability")


@bp.route("/scans")
@login_required
def history():
    db = get_db()
    scan_type = request.args.get("type", "")
    status = request.args.get("status", "")
    page = max(1, request.args.get("page", 1, type=int))
    where, params = ["user_id = ?"], [g.user["id"]]
    if scan_type in TYPE_LABELS:
        where.append("scan_type = ?")
        params.append(scan_type)
    if status in ("completed", "failed", "cancelled", "running", "queued"):
        where.append("status = ?")
        params.append(status)
    clause = " AND ".join(where)
    total = db.execute(f"SELECT COUNT(*) FROM scans WHERE {clause}", params).fetchone()[0]
    rows = db.execute(
        f"SELECT id, scan_type, target, status, progress, created_at, started_at, finished_at, summary "
        f"FROM scans WHERE {clause} ORDER BY created_at DESC LIMIT ? OFFSET ?",
        params + [PAGE_SIZE, (page - 1) * PAGE_SIZE]).fetchall()
    return render_template(
        "scans/history.html", scans=rows, total=total, page=page,
        pages=max(1, -(-total // PAGE_SIZE)), scan_type=scan_type, status=status,
        labels=TYPE_LABELS, loads=loads)


@bp.route("/scans/<scan_id>")
@login_required
def detail(scan_id):
    scan = get_scan(scan_id)
    result = loads(scan["result"], {})
    return render_template(
        "scans/detail.html", scan=scan, result=result, options=loads(scan["options"], {}),
        labels=TYPE_LABELS, is_owner=scan["user_id"] == g.user["id"])


@bp.route("/scans/<scan_id>/status")
@login_required
def status(scan_id):
    scan = get_scan(scan_id)
    return jsonify(status=scan["status"], progress=scan["progress"], message=scan["message"])


@bp.route("/scans/<scan_id>/cancel", methods=["POST"])
@login_required
def cancel(scan_id):
    scan = get_scan(scan_id, owner_only=g.user["role"] != "admin")
    if manager().cancel(get_db(), scan["id"]):
        audit("scan.cancelled", f"Cancelled {TYPE_LABELS[scan['scan_type']].lower()} of {scan['target'][:120]}")
        flash("Cancelling the scan.", "info")
    return redirect(url_for("scans.detail", scan_id=scan_id))


@bp.route("/scans/<scan_id>/delete", methods=["POST"])
@login_required
def delete(scan_id):
    scan = get_scan(scan_id, owner_only=True)
    if scan["status"] in ("queued", "running"):
        flash("Cancel the scan before deleting it.", "error")
        return redirect(url_for("scans.detail", scan_id=scan_id))
    db = get_db()
    db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    db.commit()
    audit("scan.deleted", f"Deleted {TYPE_LABELS[scan['scan_type']].lower()} of {scan['target'][:120]}")
    flash("Scan deleted.", "success")
    return redirect(url_for("scans.history"))


@bp.route("/scans/<scan_id>/rerun", methods=["POST"])
@login_required
def rerun(scan_id):
    scan = get_scan(scan_id, owner_only=True)
    try:
        new_id = manager().submit(get_db(), g.user["id"], scan["scan_type"], scan["target"],
                                  loads(scan["options"], {}))
    except (TargetError, ScanLimitError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("scans.detail", scan_id=scan_id))
    audit("scan.started", f"{TYPE_LABELS[scan['scan_type']]} of {scan['target'][:120]} (repeat)")
    return redirect(url_for("scans.detail", scan_id=new_id))


# -------------------------------------------------------------------- exports

def _safe_cell(value) -> str:
    """Stop spreadsheet programs from running banner text as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def result_rows(result: dict):
    """Flatten a result into (header, rows) for CSV."""
    kind = result.get("type")
    if kind == "network":
        header = ["IP address", "Hostname", "MAC address", "Vendor", "Device type", "Operating system", "Open ports"]
        rows = [[h["ip"], h["hostname"], h["mac"], h["vendor"], h["device_type"], h["os"],
                 " ".join(f"{p['port']}/{p['protocol']}" for p in h["ports"])] for h in result["hosts"]]
    elif kind == "port":
        header = ["Host", "Hostname", "Port", "Protocol", "State", "Service", "Product", "Version", "Extra"]
        rows = [[h["ip"], h["hostname"], p["port"], p["protocol"], p["state"], p["service"],
                 p["product"], p["version"], p["extrainfo"]] for h in result["hosts"] for p in h["ports"]]
    else:
        header = ["Host", "Port", "Service", "Severity", "Confidence", "Finding", "CVSS",
                  "Evidence", "Recommendation", "References"]
        rows = [[h["ip"], f["port"] or "", f["service"], f["severity"], f["confidence"], f["title"],
                 f["cvss"] if f["cvss"] is not None else "", f["evidence"], f["recommendation"],
                 " ".join(r["label"] for r in f["references"])]
                for h in result["hosts"] for f in h["findings"]]
    return header, rows


def export_name(scan, extension: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9.]+", "-", scan["target"]).strip("-")[:40] or "scan"
    return f"nasst_{scan['scan_type']}_{slug}_{scan['created_at'][:10]}.{extension}"


def _completed(scan_id):
    scan = get_scan(scan_id)
    result = loads(scan["result"])
    if scan["status"] != "completed" or not result:
        abort(404)
    return scan, result


@bp.route("/scans/<scan_id>/export.csv")
@login_required
def export_csv(scan_id):
    scan, result = _completed(scan_id)
    header, rows = result_rows(result)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    writer.writerows([[_safe_cell(cell) for cell in row] for row in rows])
    return Response(
        "﻿" + buffer.getvalue(), mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{export_name(scan, "csv")}"'})


@bp.route("/scans/<scan_id>/export.json")
@login_required
def export_json(scan_id):
    scan, result = _completed(scan_id)
    payload = {
        "tool": "NASST Scanner", "version": current_app.config["VERSION"],
        "scan_id": scan["id"], "created_at": scan["created_at"], "finished_at": scan["finished_at"],
        "result": result,
    }
    return Response(
        json.dumps(payload, indent=2), mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{export_name(scan, "json")}"'})
