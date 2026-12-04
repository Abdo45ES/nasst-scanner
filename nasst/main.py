"""Dashboard."""
from __future__ import annotations

from datetime import timedelta

from flask import Blueprint, current_app, g, jsonify, redirect, render_template, url_for

from . import twofactor
from .db import get_db, loads, past_str, utcnow
from .scanner.nmap_runner import nmap_info
from .scans import TYPE_LABELS
from .sessions import login_required

bp = Blueprint("main", __name__)

SEVERITIES = ["critical", "high", "medium", "low", "info"]
ACTIVITY_DAYS = 14


def posture(db, user_id: int) -> dict:
    """Findings from the most recent vulnerability scan of each target."""
    rows = db.execute(
        "SELECT id, target, finished_at, summary FROM scans WHERE user_id = ? AND scan_type = 'vulnerability' "
        "AND status = 'completed' ORDER BY finished_at DESC LIMIT 200", (user_id,)).fetchall()
    seen, targets = set(), []
    totals = {level: 0 for level in SEVERITIES}
    for row in rows:
        if row["target"] in seen:
            continue
        seen.add(row["target"])
        summary = loads(row["summary"], {})
        severity = summary.get("severity", {})
        for level in SEVERITIES:
            totals[level] += int(severity.get(level, 0))
        targets.append({"id": row["id"], "target": row["target"], "finished_at": row["finished_at"],
                        "severity": severity, "rating": summary.get("rating", ""),
                        "rating_level": summary.get("rating_level", "none"),
                        "findings": summary.get("findings", 0)})
    worst = next((level for level in SEVERITIES[:4] if totals[level]), None)
    return {"totals": totals, "total": sum(totals.values()), "targets": targets[:6],
            "assessed": len(targets), "worst": worst}


def activity(db, user_id: int) -> dict:
    today = utcnow().date()
    days = [today - timedelta(days=offset) for offset in range(ACTIVITY_DAYS - 1, -1, -1)]
    counts = {day.isoformat(): {"network": 0, "port": 0, "vulnerability": 0} for day in days}
    rows = db.execute(
        "SELECT substr(created_at, 1, 10) AS day, scan_type, COUNT(*) AS n FROM scans "
        "WHERE user_id = ? AND created_at >= ? GROUP BY day, scan_type",
        (user_id, past_str(days=ACTIVITY_DAYS))).fetchall()
    for row in rows:
        if row["day"] in counts:
            counts[row["day"]][row["scan_type"]] = row["n"]
    series = [{"date": day.isoformat(), "label": day.strftime("%d %b"), **counts[day.isoformat()],
               "total": sum(counts[day.isoformat()].values())} for day in days]
    return {"days": series, "max": max([item["total"] for item in series] + [1]),
            "total": sum(item["total"] for item in series)}


@bp.route("/")
def index():
    return redirect(url_for("main.dashboard" if g.user is not None else "auth.login"))


@bp.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user_id = g.user["id"]
    by_type = {key: 0 for key in TYPE_LABELS}
    for row in db.execute("SELECT scan_type, COUNT(*) AS n FROM scans WHERE user_id = ? GROUP BY scan_type",
                          (user_id,)):
        by_type[row["scan_type"]] = row["n"]
    recent = db.execute(
        "SELECT id, scan_type, target, status, progress, created_at, finished_at, summary FROM scans "
        "WHERE user_id = ? ORDER BY created_at DESC LIMIT 8", (user_id,)).fetchall()
    reports = db.execute("SELECT COUNT(*) FROM reports WHERE user_id = ?", (user_id,)).fetchone()[0]
    cfg = current_app.config
    return render_template(
        "dashboard.html", by_type=by_type, total=sum(by_type.values()), recent=recent, reports=reports,
        posture=posture(db, user_id), activity=activity(db, user_id), labels=TYPE_LABELS, loads=loads,
        nmap=nmap_info(cfg), two_factor_on=twofactor.is_enabled(user_id),
        scope_private=cfg["SCAN_SCOPE"] == "private", cve_enabled=cfg["CVE_LOOKUP"],
        severities=SEVERITIES)


@bp.route("/healthz")
def healthz():
    get_db().execute("SELECT 1").fetchone()
    return jsonify(status="ok")
