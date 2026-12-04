"""Port scanning."""
from __future__ import annotations

import ipaddress

from .nmap_runner import NmapError, ScanContext, is_privileged, run_nmap
from .targets import TargetSpec

SCAN_TYPES = {
    "connect": ("TCP connect", "-sT", False),
    "syn": ("TCP SYN (stealth)", "-sS", True),
    "udp": ("UDP", "-sU", True),
}
TIMINGS = {"polite": "-T2", "normal": "-T3", "fast": "-T4"}
SHOWN_STATES = {"open", "open|filtered", "unfiltered"}


def clean_port(port: dict) -> dict:
    return {
        "port": port["port"], "protocol": port["protocol"], "state": port["state"],
        "reason": port["reason"], "service": port["service"] or "unknown",
        "product": port["product"], "version": port["version"], "extrainfo": port["extrainfo"],
        "tunnel": port["tunnel"], "cpe": port["cpe"],
    }


def run_port_scan(spec: TargetSpec, port_args: list[str], options: dict, config,
                  ctx: ScanContext | None = None) -> dict:
    ctx = ctx or ScanContext()
    privileged = is_privileged(config)
    scan_type = options.get("scan_type", "connect")
    if scan_type not in SCAN_TYPES:
        raise NmapError("Unknown scan type.")
    label, flag, needs_privilege = SCAN_TYPES[scan_type]
    notes = []
    if needs_privilege and not privileged:
        if scan_type == "udp":
            raise NmapError("UDP scans need raw-socket privileges. Run with sudo, or grant nmap the "
                            "capability (see README) and set NMAP_PRIVILEGED=true.")
        notes.append("SYN scan needs raw-socket privileges, so a TCP connect scan was run instead.")
        scan_type, (label, flag, _) = "connect", SCAN_TYPES["connect"]

    args = [flag, TIMINGS.get(options.get("timing"), "-T4"), "--max-retries", "2",
            "--host-timeout", f"{config['SCAN_TIMEOUT']}s"] + port_args
    if scan_type == "udp":
        args += ["--max-scan-delay", "20ms"]
    if options.get("service_detection", True):
        args += ["-sV", "--version-intensity", "2" if scan_type == "udp" else "5"]
    if options.get("os_detection"):
        if privileged:
            args += ["-O", "--osscan-limit"]
        else:
            notes.append("OS detection needs raw-socket privileges and was skipped.")
    if options.get("skip_ping"):
        args.append("-Pn")

    hosts = run_nmap(args, spec.nmap_targets, config, ctx, ipv6=spec.ipv6, span=(2, 97), label=label + " scan")

    results, open_total, services = [], 0, {}
    for host in sorted(hosts, key=lambda h: ipaddress.ip_address(h["ip"])):
        if host["state"] != "up":
            continue
        ports = [clean_port(p) for p in host["ports"] if p["state"] in SHOWN_STATES]
        hidden = {}
        for port in host["ports"]:
            if port["state"] not in SHOWN_STATES:
                hidden[port["state"]] = hidden.get(port["state"], 0) + 1
        for extra in host["extraports"]:
            hidden[extra["state"]] = hidden.get(extra["state"], 0) + extra["count"]
        for port in ports:
            if port["state"] == "open":
                open_total += 1
                services[port["service"]] = services.get(port["service"], 0) + 1
        results.append({
            "ip": host["ip"],
            "hostname": host["hostnames"][0] if host["hostnames"] else "",
            "mac": host["mac"], "vendor": host["vendor"],
            "os": host["os"][0]["name"] if host["os"] else "",
            "ports": sorted(ports, key=lambda p: (p["protocol"], p["port"])),
            "hidden": hidden,
        })

    if not results:
        notes.append("No host answered. If the target blocks ping, run the scan again with "
                     "\"Skip host discovery\" turned on.")
    return {
        "type": "port",
        "target": spec.display,
        "scan_type": label,
        "privileged": privileged,
        "hosts": results,
        "notes": notes,
        "summary": {
            "hosts_up": len(results),
            "open_ports": open_total,
            "services": dict(sorted(services.items(), key=lambda item: -item[1])[:12]),
        },
    }
