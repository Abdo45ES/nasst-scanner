"""Runs nmap as a subprocess and turns its XML output into plain dictionaries.

nmap is started with an argument list (never through a shell), reports progress
through --stats-every, and can be cancelled or timed out at any moment.
"""
from __future__ import annotations

import atexit
import os
import re
import shutil
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from functools import lru_cache

try:  # POSIX only; on Windows scans still run, just without live percentages
    import fcntl
    import pty
    import termios
except ImportError:  # pragma: no cover
    pty = None

PROGRESS_RE = re.compile(r'<taskprogress task="([^"]*)"[^>]*percent="([\d.]+)"')

_running: set = set()
_running_lock = threading.Lock()


@atexit.register
def _stop_all() -> None:
    """Do not leave nmap running after the server exits."""
    with _running_lock:
        processes = list(_running)
    for process in processes:
        _stop(process)


class NmapError(RuntimeError):
    """nmap is missing or failed."""


class ScanCancelled(Exception):
    """The user cancelled the scan."""


class ScanContext:
    """Callbacks a running scan uses to report progress and notice cancellation."""

    def __init__(self, progress=None, cancelled=None):
        self._progress = progress or (lambda percent, message: None)
        self._cancelled = cancelled or (lambda: False)

    def progress(self, percent: float, message: str) -> None:
        self._progress(int(max(0, min(100, percent))), message)

    def cancelled(self) -> bool:
        return bool(self._cancelled())


def find_nmap(config) -> str | None:
    configured = config.get("NMAP_PATH")
    if configured:
        return configured if os.path.isfile(configured) and os.access(configured, os.X_OK) else None
    found = shutil.which("nmap")
    if found:
        return found
    # The Windows installer does not always add nmap to PATH.
    for candidate in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe",
                      "/usr/local/bin/nmap", "/opt/homebrew/bin/nmap"):
        if os.path.isfile(candidate):
            return candidate
    return None


def is_root() -> bool:
    """root on Linux/macOS, an elevated (Administrator) process on Windows."""
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def is_privileged(config) -> bool:
    """True when raw-socket scans (SYN, UDP, OS detection, ARP) are available."""
    return is_root() or bool(config.get("NMAP_PRIVILEGED"))


@lru_cache(maxsize=4)
def _version(path: str) -> str:
    try:
        output = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    match = re.search(r"Nmap version ([\w.]+)", output)
    return match.group(1) if match else ""


def nmap_info(config) -> dict:
    path = find_nmap(config)
    return {
        "path": path,
        "available": bool(path),
        "version": _version(path) if path else "",
        "privileged": is_privileged(config),
    }


def run_nmap(args: list[str], targets: list[str], config, ctx: ScanContext | None = None,
             timeout: int | None = None, ipv6: bool = False,
             span: tuple[int, int] = (0, 100), label: str = "Scanning") -> list[dict]:
    """Run nmap and return the parsed hosts. `span` maps nmap's 0-100% onto the job's progress bar."""
    ctx = ctx or ScanContext()
    path = find_nmap(config)
    if not path:
        raise NmapError("nmap is not installed. Install it with: sudo apt install nmap")
    for target in targets:
        if not target or target.startswith("-"):
            raise NmapError("Refusing to run nmap with an unsafe target.")

    command = [path, "-oX", "-", "--stats-every", "2s"]
    if not is_root():
        command.append("--privileged" if config.get("NMAP_PRIVILEGED") else "--unprivileged")
    if ipv6:
        command.append("-6")
    command += list(args) + list(targets)

    timeout = timeout or config["SCAN_TIMEOUT"]
    # nmap prints its periodic progress only when it has a terminal, so give it
    # a private pseudo-terminal. Results still arrive through the stdout pipe.
    master = slave = None
    attach = None
    if pty is not None:
        try:
            master, slave = pty.openpty()

            def attach(fd=slave):  # runs in the child just before nmap starts
                os.setsid()
                fcntl.ioctl(fd, termios.TIOCSCTTY, 0)
        except OSError:
            master = slave = attach = None
    try:
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=slave if slave is not None else subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace", preexec_fn=attach,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),  # no console pop-up on Windows
        )
    except OSError as exc:
        for fd in (master, slave):
            if fd is not None:
                os.close(fd)
        raise NmapError(f"Could not start nmap: {exc}") from exc
    if slave is not None:
        os.close(slave)
    with _running_lock:
        _running.add(process)

    chunks: list[str] = []
    errors: list[str] = []
    state = {"task": label, "percent": 0.0, "finished": 0, "best": 0.0}

    def read_stdout():
        for line in process.stdout:
            chunks.append(line)
            progress = PROGRESS_RE.search(line)
            if progress:
                if state["task"] not in (label, progress.group(1)):
                    state["finished"] += 1      # nmap moved on to its next task
                state["task"], state["percent"] = progress.group(1), float(progress.group(2))

    def read_stderr():
        for line in process.stderr:
            errors.append(line)

    readers = [threading.Thread(target=read_stdout, daemon=True), threading.Thread(target=read_stderr, daemon=True)]
    for reader in readers:
        reader.start()

    low, high = span
    started = time.monotonic()
    try:
        while process.poll() is None:
            if ctx.cancelled():
                raise ScanCancelled()
            if time.monotonic() - started > timeout:
                raise NmapError(f"The scan was stopped after reaching the {timeout // 60}-minute time limit.")
            # nmap reports progress per task (ping, port scan, service scan, scripts...).
            # Each new task takes half of what is left, so the bar only ever moves forward.
            remaining = 0.5 ** state["finished"]
            fraction = 1.0 - remaining + remaining * 0.5 * state["percent"] / 100.0
            state["best"] = max(state["best"], fraction)
            message = label if state["task"] == label else f"{label} ({state['task'].lower()})"
            ctx.progress(low + (high - low) * state["best"], message)
            time.sleep(0.4)
    except BaseException:
        _stop(process)
        raise
    finally:
        for reader in readers:
            reader.join(timeout=5)
        with _running_lock:
            _running.discard(process)
        if master is not None:
            os.close(master)

    output = "".join(chunks)
    stderr = "".join(errors).strip()
    if process.returncode != 0:
        raise NmapError(_friendly_error(stderr) or f"nmap exited with status {process.returncode}.")
    ctx.progress(high, label)
    return parse_xml(output, stderr)


def _stop(process) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def _friendly_error(stderr: str) -> str:
    lowered = stderr.lower()
    if "requires root privileges" in lowered or "operation not permitted" in lowered:
        return ("This scan type needs raw-socket privileges. Run the app with sudo, or grant nmap "
                "the capability (see README) and set NMAP_PRIVILEGED=true.")
    if "failed to resolve" in lowered:
        return "nmap could not resolve the target."
    lines = [line for line in stderr.splitlines() if line.strip() and not line.startswith("WARNING")]
    return lines[-1][:300] if lines else ""


# ------------------------------------------------------------------- XML parsing

def _script_value(node):
    """Convert nmap's structured script output (<table>/<elem>) to dicts and lists."""
    keyed, items = {}, []
    for child in node:
        if child.tag == "elem":
            value = (child.text or "").strip()
        elif child.tag == "table":
            value = _script_value(child)
        else:
            continue
        key = child.get("key")
        if key is None:
            items.append(value)
        else:
            keyed[key] = value
    if keyed and items:
        keyed["_items"] = items
        return keyed
    return keyed or items


def _scripts(parent) -> dict:
    scripts = {}
    for script in parent.findall("script"):
        scripts[script.get("id", "")] = {
            "output": (script.get("output") or "").strip()[:4000],
            "data": _script_value(script),
        }
    return scripts


def parse_xml(xml_text: str, stderr: str = "") -> list[dict]:
    if not xml_text.strip():
        raise NmapError(_friendly_error(stderr) or "nmap produced no output.")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise NmapError(f"Could not read nmap's output: {exc}") from exc

    hosts = []
    for node in root.findall("host"):
        status = node.find("status")
        host = {
            "ip": "", "mac": "", "vendor": "", "hostnames": [],
            "state": status.get("state", "unknown") if status is not None else "unknown",
            "reason": status.get("reason", "") if status is not None else "",
            "ports": [], "extraports": [], "os": [], "hostscripts": {},
        }
        for address in node.findall("address"):
            kind = address.get("addrtype")
            if kind in ("ipv4", "ipv6") and not host["ip"]:
                host["ip"] = address.get("addr", "")
            elif kind == "mac":
                host["mac"] = address.get("addr", "").upper()
                host["vendor"] = address.get("vendor", "")
        for name in node.findall("hostnames/hostname"):
            value = name.get("name", "")
            if value and value not in host["hostnames"]:
                host["hostnames"].append(value)

        ports_node = node.find("ports")
        if ports_node is not None:
            for extra in ports_node.findall("extraports"):
                host["extraports"].append({"state": extra.get("state", ""), "count": int(extra.get("count", 0) or 0)})
            for port in ports_node.findall("port"):
                state = port.find("state")
                service = port.find("service")
                entry = {
                    "port": int(port.get("portid", 0)),
                    "protocol": port.get("protocol", "tcp"),
                    "state": state.get("state", "") if state is not None else "",
                    "reason": state.get("reason", "") if state is not None else "",
                    "service": "", "product": "", "version": "", "extrainfo": "",
                    "tunnel": "", "cpe": [], "scripts": _scripts(port),
                }
                if service is not None:
                    entry.update(
                        service=service.get("name", ""), product=service.get("product", ""),
                        version=service.get("version", ""), extrainfo=service.get("extrainfo", ""),
                        tunnel=service.get("tunnel", ""),
                        cpe=[cpe.text.strip() for cpe in service.findall("cpe") if cpe.text],
                    )
                host["ports"].append(entry)

        for match in node.findall("os/osmatch"):
            host["os"].append({"name": match.get("name", ""), "accuracy": int(match.get("accuracy", 0) or 0)})
        hostscript = node.find("hostscript")
        if hostscript is not None:
            host["hostscripts"] = _scripts(hostscript)
        if host["ip"]:
            hosts.append(host)
    return hosts
