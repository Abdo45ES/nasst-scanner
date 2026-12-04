"""Background scan jobs.

A scan can take minutes, so it never runs inside a web request. Requests put a
row in the `scans` table and hand the work to a small thread pool; the page
polls the row for progress. State lives in the database, so progress and
results survive page reloads and are visible to every server thread.
"""
from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .db import connect, now_str
from .scanner.discovery import run_discovery
from .scanner.nmap_runner import NmapError, ScanCancelled, ScanContext
from .scanner.ports import run_port_scan
from .scanner.targets import TargetError, parse_ports, parse_targets
from .scanner.vuln import run_vulnerability_scan

log = logging.getLogger("nasst.jobs")
ACTIVE = ("queued", "running")


class ScanLimitError(Exception):
    """The user already has the maximum number of scans in progress."""


class ScanManager:
    def __init__(self, config):
        self.config = config
        self.pool = ThreadPoolExecutor(max_workers=config["MAX_CONCURRENT_SCANS"], thread_name_prefix="scan")
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- submit
    def submit(self, db, user_id: int, scan_type: str, target: str, options: dict) -> str:
        """Validate the request, store it and queue it. Raises TargetError / ScanLimitError."""
        # Validation happens here, in the request, so the user gets the error immediately.
        self._prepare(scan_type, target, options)
        with self._lock:
            active = db.execute(
                "SELECT COUNT(*) FROM scans WHERE user_id = ? AND status IN ('queued', 'running')",
                (user_id,)).fetchone()[0]
            if active >= self.config["MAX_ACTIVE_SCANS_PER_USER"]:
                raise ScanLimitError(
                    f"You already have {active} scans in progress. Wait for one to finish or cancel it.")
            scan_id = secrets.token_hex(16)
            db.execute(
                "INSERT INTO scans (id, user_id, scan_type, target, options, status, message, created_at) "
                "VALUES (?, ?, ?, ?, ?, 'queued', 'Waiting to start', ?)",
                (scan_id, user_id, scan_type, target.strip(), json.dumps(options), now_str()),
            )
            db.commit()
        self.pool.submit(self._run, scan_id)
        return scan_id

    def _prepare(self, scan_type: str, target: str, options: dict):
        if scan_type == "network":
            return parse_targets(target, self.config), None
        limit = 256 if scan_type == "port" else 16
        spec = parse_targets(target, self.config, max_hosts=limit)
        port_args, label, count = parse_ports(options.get("ports", "top100"), options.get("custom_ports", ""))
        if options.get("scan_type") == "udp" and count > 1024:
            raise TargetError("UDP scans are slow: choose at most 1,024 ports.")
        if spec.host_count * count > 4_000_000:
            raise TargetError("That is too many host and port combinations for one scan. Narrow it down.")
        options["ports_label"] = label
        return spec, port_args

    @staticmethod
    def cancel(db, scan_id: str, user_id: int | None = None) -> bool:
        query = "UPDATE scans SET cancel_requested = 1 WHERE id = ? AND status IN ('queued', 'running')"
        params: list = [scan_id]
        if user_id is not None:
            query += " AND user_id = ?"
            params.append(user_id)
        cursor = db.execute(query, params)
        db.commit()
        return cursor.rowcount == 1

    # ------------------------------------------------------------------- run
    def _run(self, scan_id: str) -> None:
        conn = connect(self.config)
        try:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row is None:
                return
            if row["cancel_requested"]:
                self._finish(conn, scan_id, "cancelled", message="Cancelled before it started")
                return
            conn.execute("UPDATE scans SET status = 'running', started_at = ?, message = 'Starting' WHERE id = ?",
                         (now_str(), scan_id))
            conn.commit()

            last_write = {"time": 0.0, "percent": -1}

            def progress(percent: int, message: str) -> None:
                now = time.monotonic()
                if percent == last_write["percent"] and now - last_write["time"] < 2:
                    return
                if now - last_write["time"] < 0.8:
                    return
                last_write.update(time=now, percent=percent)
                conn.execute("UPDATE scans SET progress = ?, message = ? WHERE id = ?",
                             (percent, message[:120], scan_id))
                conn.commit()

            def cancelled() -> bool:
                flag = conn.execute("SELECT cancel_requested FROM scans WHERE id = ?", (scan_id,)).fetchone()
                return flag is None or bool(flag["cancel_requested"])

            ctx = ScanContext(progress, cancelled)
            options = json.loads(row["options"] or "{}")
            started = time.monotonic()
            spec, port_args = self._prepare(row["scan_type"], row["target"], options)
            if row["scan_type"] == "network":
                result = run_discovery(spec, options, self.config, ctx)
            elif row["scan_type"] == "port":
                result = run_port_scan(spec, port_args, options, self.config, ctx)
            else:
                result = run_vulnerability_scan(spec, port_args, options, self.config, conn, ctx)
            result["duration"] = round(time.monotonic() - started, 1)
            result["options"] = options
            self._finish(conn, scan_id, "completed", result=result, message="Finished")
        except ScanCancelled:
            self._finish(conn, scan_id, "cancelled", message="Cancelled")
        except (NmapError, TargetError) as exc:
            self._finish(conn, scan_id, "failed", error=str(exc), message="Failed")
        except Exception:  # noqa: BLE001 - a job must never take the worker thread down
            log.exception("Scan %s crashed", scan_id)
            self._finish(conn, scan_id, "failed", message="Failed",
                         error="The scan stopped because of an internal error. Details are in the server log.")
        finally:
            conn.close()

    @staticmethod
    def _finish(conn, scan_id, status, result=None, error=None, message="") -> None:
        conn.execute(
            "UPDATE scans SET status = ?, progress = ?, message = ?, finished_at = ?, summary = ?, "
            "result = ?, error = ? WHERE id = ?",
            (status, 100 if status == "completed" else 0, message, now_str(),
             json.dumps(result["summary"]) if result else None,
             json.dumps(result) if result else None, error, scan_id),
        )
        conn.commit()
