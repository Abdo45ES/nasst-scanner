"""Network discovery: find live hosts and, optionally, profile them."""
from __future__ import annotations

import ipaddress

from .nmap_runner import ScanContext, is_privileged, run_nmap
from .targets import TargetSpec

VENDOR_TYPES = [
    (("raspberry",), "Raspberry Pi"),
    (("espressif", "tuya", "shelly", "sonoff", "arduino"), "IoT device"),
    (("hikvision", "dahua", "axis comm", "reolink"), "Camera"),
    (("cisco", "tp-link", "netgear", "ubiquiti", "mikrotik", "d-link", "zyxel", "aruba",
      "juniper", "fortinet", "huawei tech", "zte", "asustek", "linksys", "tenda"), "Network device"),
    (("canon", "epson", "brother", "lexmark", "kyocera", "xerox", "ricoh"), "Printer"),
    (("vmware", "virtualbox", "qemu", "xensource", "parallels", "microsoft corp"), "Virtual machine"),
    (("apple",), "Apple device"),
    (("samsung", "xiaomi", "oppo", "vivo mobile", "oneplus", "realme", "motorola mobility"), "Phone or tablet"),
    (("dell", "lenovo", "hewlett", "intel corp", "acer", "micro-star", "gigabyte"), "Computer"),
    (("synology", "qnap", "western digital"), "NAS"),
    (("sonos", "roku", "amazon tech", "google", "lg electro", "sony"), "Media device"),
]


def classify_device(host: dict) -> str:
    """Best-effort device type from OS guess, open services and MAC vendor."""
    os_name = host["os"][0]["name"].lower() if host.get("os") else ""
    services = {p["service"].lower() for p in host.get("ports", []) if p["state"] == "open"}
    ports = {p["port"] for p in host.get("ports", []) if p["state"] == "open"}
    vendor = (host.get("vendor") or "").lower()

    if services & {"ipp", "printer", "jetdirect"} or ports & {631, 9100, 515}:
        return "Printer"
    if "rtsp" in services or 554 in ports:
        return "Camera"
    for keys, label in VENDOR_TYPES[:4]:
        if any(key in vendor for key in keys):
            return label
    if os_name:
        if "windows" in os_name:
            return "Windows server" if services & {"domain", "kerberos-sec", "ldap", "ms-sql-s"} else "Windows computer"
        if any(word in os_name for word in ("ios", "iphone", "ipad")):
            return "Phone or tablet"
        if "mac os" in os_name or "macos" in os_name or "os x" in os_name:
            return "Mac"
        if "android" in os_name:
            return "Phone or tablet"
        if any(word in os_name for word in ("routeros", "openwrt", "router", "switch", "firewall", "ios xe")):
            return "Network device"
        if "linux" in os_name or "unix" in os_name or "bsd" in os_name:
            return "Linux server" if services & {"ssh", "http", "https"} else "Linux device"
    if services & {"microsoft-ds", "netbios-ssn", "msrpc", "ms-wbt-server"}:
        return "Windows computer"
    for keys, label in VENDOR_TYPES[4:]:
        if any(key in vendor for key in keys):
            return label
    if services & {"http", "https"} and "ssh" in services:
        return "Linux server"
    if services & {"http", "https"}:
        return "Web server"
    if "ssh" in services:
        return "Linux device"
    return "Unknown"


def _sort_key(host: dict):
    return ipaddress.ip_address(host["ip"])


def run_discovery(spec: TargetSpec, options: dict, config, ctx: ScanContext | None = None) -> dict:
    ctx = ctx or ScanContext()
    detailed = options.get("mode") == "detailed"
    privileged = is_privileged(config)

    sweep_args = ["-sn", "-T4"]
    hosts = run_nmap(sweep_args, spec.nmap_targets, config, ctx, ipv6=spec.ipv6,
                     span=(2, 45 if detailed else 96), label="Finding live hosts")
    live = {host["ip"]: host for host in hosts if host["state"] == "up"}

    notes = []
    if not privileged:
        notes.append("Running without raw-socket privileges: MAC addresses, vendors and OS guesses "
                     "are not available, and hosts that block TCP probes may be missed.")

    if detailed and live:
        args = ["-F", "-sV", "--version-light", "-T4", "-Pn", "--host-timeout", "120s"]
        if privileged:
            args += ["-sS", "-O", "--osscan-limit", "--max-os-tries", "1"]
        else:
            args += ["-sT"]
        profiled = run_nmap(args, sorted(live), config, ctx, ipv6=spec.ipv6,
                            span=(46, 97), label="Profiling hosts")
        for host in profiled:
            base = live.get(host["ip"])
            if base is None:
                continue
            base["ports"] = host["ports"]
            base["os"] = host["os"]
            base["mac"] = base["mac"] or host["mac"]
            base["vendor"] = base["vendor"] or host["vendor"]
            for name in host["hostnames"]:
                if name not in base["hostnames"]:
                    base["hostnames"].append(name)

    results, type_counts = [], {}
    for host in sorted(live.values(), key=_sort_key):
        device_type = classify_device(host)
        type_counts[device_type] = type_counts.get(device_type, 0) + 1
        results.append({
            "ip": host["ip"],
            "hostname": host["hostnames"][0] if host["hostnames"] else "",
            "mac": host["mac"],
            "vendor": host["vendor"],
            "device_type": device_type,
            "os": host["os"][0]["name"] if host["os"] else "",
            "os_accuracy": host["os"][0]["accuracy"] if host["os"] else 0,
            "ports": [
                {"port": p["port"], "protocol": p["protocol"], "service": p["service"],
                 "product": " ".join(x for x in (p["product"], p["version"]) if x)}
                for p in host["ports"] if p["state"] == "open"
            ],
        })

    return {
        "type": "network",
        "target": spec.display,
        "mode": "detailed" if detailed else "quick",
        "privileged": privileged,
        "hosts": results,
        "notes": notes,
        "summary": {
            "hosts_up": len(results),
            "addresses_scanned": spec.host_count,
            "device_types": dict(sorted(type_counts.items(), key=lambda item: -item[1])),
            "open_ports": sum(len(host["ports"]) for host in results),
        },
    }
