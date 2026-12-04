"""Target and port validation.

Nothing a user types reaches the nmap command line directly: targets are parsed
into ipaddress objects, checked against the scan policy and written back out in
canonical form.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$")
MAX_TARGET_ITEMS = 16
MAX_PORT_ITEMS = 100

PORT_PRESETS = {
    "top100": ("100 most common ports", ["--top-ports", "100"], 100),
    "top1000": ("1,000 most common ports", ["--top-ports", "1000"], 1000),
    "well-known": ("Well-known ports (1-1024)", ["-p", "1-1024"], 1024),
    "all": ("All ports (1-65535)", ["-p", "1-65535"], 65535),
}


class TargetError(ValueError):
    """The target or port specification was rejected."""


@dataclass
class TargetSpec:
    display: str                      # canonical text shown to the user
    nmap_targets: list[str]           # safe to pass to nmap
    host_count: int
    ipv6: bool = False
    resolved: dict = field(default_factory=dict)  # hostname -> ip


def _allowed(network, config) -> bool:
    if network.is_multicast or network.is_unspecified or network.is_reserved:
        return False
    if network.version == 4 and network.overlaps(ipaddress.ip_network("0.0.0.0/8")):
        return False
    if any(network.version == allowed.version and network.subnet_of(allowed)
           for allowed in config["SCAN_ALLOWLIST"]):
        return True
    if config["SCAN_SCOPE"] == "any":
        return True
    return network.is_private or network.is_loopback or network.is_link_local


def _scope_error(text: str) -> TargetError:
    return TargetError(
        f"{text} is outside the allowed scan scope. Only private, loopback and "
        "allow-listed networks can be scanned (see SCAN_SCOPE and SCAN_ALLOWLIST in .env)."
    )


def _parse_item(item: str, config, allow_networks: bool):
    """Return (networks, display text, hostname or None)."""
    # a.b.c.d-e.f.g.h  or  a.b.c.d-N
    if "-" in item and item.count(".") >= 3 and not re.search(r"[A-Za-z]", item):
        start_text, end_text = item.split("-", 1)
        try:
            start = ipaddress.IPv4Address(start_text.strip())
            end_text = end_text.strip()
            if end_text.isdigit():
                end = ipaddress.IPv4Address(".".join(str(start).split(".")[:3] + [end_text]))
            else:
                end = ipaddress.IPv4Address(end_text)
        except ValueError:
            raise TargetError(f"'{item}' is not a valid address range.")
        if end < start:
            raise TargetError(f"'{item}': the range ends before it starts.")
        if not allow_networks and end != start:
            raise TargetError("This scan takes single hosts, not ranges.")
        networks = list(ipaddress.summarize_address_range(start, end))
        return networks, f"{start}-{end}" if end != start else str(start), None

    if "/" in item:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise TargetError(f"'{item}' is not a valid network. Use CIDR notation such as 192.168.1.0/24.")
        if network.version == 6 and network.num_addresses > 1:
            raise TargetError("IPv6 networks are too large to sweep. Enter single IPv6 addresses.")
        if not allow_networks and network.num_addresses > 1:
            raise TargetError("This scan takes single hosts, not networks.")
        return [network], str(network), None

    try:
        address = ipaddress.ip_address(item)
        return [ipaddress.ip_network(address)], str(address), None
    except ValueError:
        pass

    if not HOSTNAME_RE.match(item) or item.replace(".", "").isdigit():
        raise TargetError(f"'{item}' is not a valid IP address, range, network or hostname.")
    try:
        infos = socket.getaddrinfo(item, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise TargetError(f"The hostname '{item}' could not be resolved.")
    address = ipaddress.ip_address(infos[0][4][0])
    # The resolved address is what gets scanned, so a later DNS change cannot
    # redirect the scan somewhere else.
    return [ipaddress.ip_network(address)], f"{item} ({address})", item


def parse_targets(raw: str, config, allow_networks: bool = True, max_hosts: int | None = None) -> TargetSpec:
    raw = (raw or "").strip()
    if not raw:
        raise TargetError("Enter a target to scan.")
    if len(raw) > 400:
        raise TargetError("The target list is too long.")
    items = [part for part in re.split(r"[,\s]+", raw) if part]
    if len(items) > MAX_TARGET_ITEMS:
        raise TargetError(f"Enter at most {MAX_TARGET_ITEMS} targets per scan.")

    limit = min(max_hosts or config["MAX_SCAN_HOSTS"], config["MAX_SCAN_HOSTS"])
    networks, displays, resolved = [], [], {}
    for item in items:
        nets, display, hostname = _parse_item(item, config, allow_networks)
        for net in nets:
            if not _allowed(net, config):
                raise _scope_error(display)
        networks.extend(nets)
        displays.append(display)
        if hostname:
            resolved[hostname] = str(nets[0].network_address)

    versions = {net.version for net in networks}
    if len(versions) > 1:
        raise TargetError("Scan IPv4 and IPv6 targets separately.")
    networks = list(ipaddress.collapse_addresses(networks))
    host_count = sum(net.num_addresses for net in networks)
    if host_count > limit:
        raise TargetError(
            f"That is {host_count:,} addresses; the limit for this scan is {limit:,}. Narrow the target.")

    nmap_targets = [str(net.network_address) if net.num_addresses == 1 else str(net) for net in networks]
    return TargetSpec(
        display=", ".join(displays), nmap_targets=nmap_targets, host_count=host_count,
        ipv6=versions == {6}, resolved=resolved,
    )


def parse_ports(preset: str, custom: str = ""):
    """Return (nmap arguments, label, number of ports)."""
    preset = (preset or "top100").strip()
    if preset in PORT_PRESETS:
        label, args, count = PORT_PRESETS[preset]
        return list(args), label, count
    if preset != "custom":
        raise TargetError("Unknown port selection.")

    custom = (custom or "").replace(" ", "")
    if not custom:
        raise TargetError("Enter the ports to scan, for example 22,80,443 or 8000-8100.")
    parts = [part for part in custom.split(",") if part]
    if len(parts) > MAX_PORT_ITEMS:
        raise TargetError(f"Enter at most {MAX_PORT_ITEMS} ports or ranges.")
    ports: set[int] = set()
    cleaned = []
    for part in parts:
        match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not match:
            raise TargetError(f"'{part}' is not a valid port or range.")
        low = int(match.group(1))
        high = int(match.group(2) or low)
        if not (1 <= low <= 65535 and 1 <= high <= 65535) or high < low:
            raise TargetError(f"'{part}' is not a valid port range (1-65535).")
        ports.update(range(low, high + 1))
        cleaned.append(f"{low}-{high}" if high != low else str(low))
    spec = ",".join(cleaned)
    return ["-p", spec], f"Custom ({spec})" if len(spec) <= 40 else f"Custom ({len(ports)} ports)", len(ports)
