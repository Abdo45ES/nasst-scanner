import ipaddress

import pytest

from nasst.scanner.targets import TargetError, parse_ports, parse_targets

CONFIG = {"SCAN_SCOPE": "private", "SCAN_ALLOWLIST": [], "MAX_SCAN_HOSTS": 1024}


def test_single_address_and_network():
    assert parse_targets("192.168.1.10", CONFIG).nmap_targets == ["192.168.1.10"]
    spec = parse_targets("192.168.1.7/24", CONFIG)
    assert spec.nmap_targets == ["192.168.1.0/24"] and spec.host_count == 256


def test_ranges_are_canonicalised():
    spec = parse_targets("10.0.0.10-12", CONFIG)
    assert spec.host_count == 3
    assert all("/" in t or t.count(".") == 3 for t in spec.nmap_targets)
    assert parse_targets("10.0.0.1-10.0.0.4, 127.0.0.1", CONFIG).host_count == 5


@pytest.mark.parametrize("bad", [
    "", "8.8.8.8", "1.1.1.0/24", "-iL /etc/passwd", "192.168.1.1; rm -rf /", "--script=evil",
    "192.168.1.1 -oN /tmp/x", "$(id)", "10.0.0.5-10.0.0.1", "224.0.0.1", "0.0.0.0", "10.0.0.0/8",
    "999.1.1.1", "fe80::/64",
])
def test_rejects_unsafe_or_out_of_scope(bad):
    with pytest.raises(TargetError):
        parse_targets(bad, CONFIG)


def test_nothing_that_looks_like_an_option_survives():
    for raw in ["127.0.0.1", "192.168.0.0/30", "10.1.1.1-9", "localhost"]:
        for target in parse_targets(raw, CONFIG).nmap_targets:
            assert not target.startswith("-")
            ipaddress.ip_network(target)  # always a plain address or network


def test_scope_any_and_allowlist():
    with pytest.raises(TargetError):
        parse_targets("1.1.1.1", dict(CONFIG, SCAN_SCOPE="private"))
    allow = dict(CONFIG, SCAN_ALLOWLIST=[ipaddress.ip_network("8.8.8.0/24")])
    assert parse_targets("8.8.8.8", allow).host_count == 1
    assert parse_targets("8.8.4.4", dict(CONFIG, SCAN_SCOPE="any")).host_count == 1


def test_single_host_mode_and_limits():
    with pytest.raises(TargetError):
        parse_targets("192.168.1.0/24", CONFIG, allow_networks=False)
    with pytest.raises(TargetError):
        parse_targets("192.168.0.0/24", CONFIG, max_hosts=16)


def test_ports():
    assert parse_ports("top100")[0] == ["--top-ports", "100"]
    args, label, count = parse_ports("custom", "22, 80,443,8000-8002")
    assert args == ["-p", "22,80,443,8000-8002"] and count == 6
    for bad in ["", "0", "70000", "80-22", "22;id", "-p-", "a-b", "22,,--script"]:
        with pytest.raises(TargetError):
            parse_ports("custom", bad)
    with pytest.raises(TargetError):
        parse_ports("everything")
