from datetime import datetime

from nasst.scanner import vuln
from nasst.scanner.cve import cpe22_to_23, parse_nvd, severity_from_score
from nasst.scanner.discovery import classify_device
from nasst.scanner.nmap_runner import parse_xml

XML = """<?xml version="1.0"?>
<nmaprun>
<host><status state="up" reason="arp-response"/>
<address addr="192.168.1.20" addrtype="ipv4"/><address addr="b8:27:eb:11:22:33" addrtype="mac" vendor="Raspberry Pi Foundation"/>
<hostnames><hostname name="pi.lan" type="PTR"/></hostnames>
<ports><extraports state="closed" count="97"/>
<port protocol="tcp" portid="21"><state state="open" reason="syn-ack"/><service name="ftp" product="vsftpd" version="3.0.3"><cpe>cpe:/a:vsftpd:vsftpd:3.0.3</cpe></service>
  <script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="7.4"/>
  <script id="ssh2-enum-algos" output="..."><table key="kex_algorithms"><elem>curve25519-sha256</elem><elem>diffie-hellman-group1-sha1</elem></table>
  <table key="encryption_algorithms"><elem>aes128-ctr</elem><elem>3des-cbc</elem></table></script></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="http" tunnel="ssl" product="nginx" version="1.14.0"/>
  <script id="ssl-enum-ciphers" output="..."><table key="TLSv1.0"><table key="ciphers"><table><elem key="name">TLS_RSA_WITH_3DES_EDE_CBC_SHA</elem></table></table></table>
  <table key="TLSv1.2"><table key="ciphers"><table><elem key="name">TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256</elem></table></table></table><elem key="least strength">C</elem></script>
  <script id="ssl-cert" output="..."><table key="subject"><elem key="commonName">pi.lan</elem></table><table key="issuer"><elem key="commonName">pi.lan</elem></table>
  <table key="pubkey"><elem key="type">rsa</elem><elem key="bits">1024</elem></table><table key="validity"><elem key="notBefore">2020-01-01T00:00:00</elem><elem key="notAfter">2021-01-01T00:00:00</elem></table>
  <elem key="sig_algo">sha1WithRSAEncryption</elem></script></port>
<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds"/></port>
<port protocol="tcp" portid="8080"><state state="closed" reason="reset"/><service name="http-proxy"/></port>
</ports>
<os><osmatch name="Linux 4.15" accuracy="96"/></os>
<hostscript><script id="smb-protocols" output="dialects: NT LM 0.12 (SMBv1) [dangerous, but default], 2:0:2"/>
<script id="smb2-security-mode" output="3:1:1: Message signing enabled but not required"/></hostscript>
</host>
<host><status state="down" reason="no-response"/><address addr="192.168.1.21" addrtype="ipv4"/></host>
</nmaprun>"""


def host():
    return parse_xml(XML)[0]


def test_parse_xml():
    hosts = parse_xml(XML)
    assert [h["state"] for h in hosts] == ["up", "down"]
    h = hosts[0]
    assert h["mac"] == "B8:27:EB:11:22:33" and h["vendor"].startswith("Raspberry")
    assert h["hostnames"] == ["pi.lan"] and h["os"][0]["accuracy"] == 96
    assert h["extraports"] == [{"state": "closed", "count": 97}]
    ssh = next(p for p in h["ports"] if p["port"] == 22)
    assert "diffie-hellman-group1-sha1" in ssh["scripts"]["ssh2-enum-algos"]["data"]["kex_algorithms"]
    assert next(p for p in h["ports"] if p["port"] == 21)["cpe"] == ["cpe:/a:vsftpd:vsftpd:3.0.3"]


def test_device_classification():
    assert classify_device(host()) == "Raspberry Pi"
    assert classify_device({"os": [], "ports": [{"port": 9100, "service": "jetdirect", "state": "open"}], "vendor": ""}) == "Printer"
    assert classify_device({"os": [{"name": "Microsoft Windows 10"}], "ports": [], "vendor": ""}) == "Windows computer"
    assert classify_device({"os": [], "ports": [], "vendor": ""}) == "Unknown"


def test_findings_are_evidence_based():
    findings = vuln.analyse_host(host(), active_http=False)
    keys = {f["key"] for f in findings}
    assert {"ftp-anonymous", "ftp-cleartext", "ssh-weak-algorithms", "tls-old-version", "tls-weak-ciphers",
            "tls-cert-expired", "tls-self-signed", "tls-weak-key", "tls-weak-signature", "smb", "smb-v1",
            "smb-signing"} <= keys
    assert 8080 not in {f["port"] for f in findings}          # closed ports produce nothing
    assert [f["severity"] for f in findings] == sorted(
        (f["severity"] for f in findings), key=vuln.SEVERITIES.index)
    assert all(f["evidence"] for f in findings)


def test_clean_host_has_no_findings():
    clean = {"ip": "10.0.0.1", "hostscripts": {}, "ports": [
        {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH", "version": "9.6",
         "extrainfo": "protocol 2.0", "tunnel": "", "cpe": [], "scripts": {"ssh2-enum-algos": {"output": "", "data": {
             "kex_algorithms": ["curve25519-sha256"], "encryption_algorithms": ["chacha20-poly1305@openssh.com"],
             "mac_algorithms": ["hmac-sha2-256-etm@openssh.com"], "server_host_key_algorithms": ["ssh-ed25519"]}}}}]}
    assert vuln.analyse_host(clean, active_http=False) == []


class FakeResponse:
    def __init__(self, status=200, headers=None):
        self.status_code, self.headers = status, headers or {}


def http_port(tunnel=""):
    return {"port": 443 if tunnel else 80, "protocol": "tcp", "state": "open", "service": "http", "product": "nginx",
            "version": "", "extrainfo": "", "tunnel": tunnel, "cpe": [], "scripts": {}}


def test_http_checks():
    bare = vuln.check_http("10.0.0.1", http_port(), fetch=lambda url, headers: FakeResponse(
        200, {"Server": "Apache/2.4.49", "Set-Cookie": "sid=1"}))
    assert {f["key"] for f in bare} == {"http-headers", "http-no-tls", "http-version-disclosure", "http-cookie-flags"}
    redirect = vuln.check_http("10.0.0.1", http_port(), fetch=lambda url, headers: FakeResponse(
        301, {"Location": "https://10.0.0.1/"}))
    assert "http-no-tls" not in {f["key"] for f in redirect}
    hardened = vuln.check_http("10.0.0.1", http_port("ssl"), fetch=lambda url, headers: FakeResponse(200, {
        "Strict-Transport-Security": "max-age=1", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Server": "nginx"}))
    assert hardened == []


def test_tls_expiry_window():
    port = http_port("ssl")
    port["scripts"] = {"ssl-cert": {"output": "", "data": {
        "subject": {"commonName": "a"}, "issuer": {"commonName": "Some CA"}, "pubkey": {"type": "rsa", "bits": "2048"},
        "validity": {"notAfter": "2030-01-20T00:00:00"}, "sig_algo": "sha256WithRSAEncryption"}}}
    assert vuln.check_tls(port, now=datetime(2029, 6, 1)) == []
    assert [f["key"] for f in vuln.check_tls(port, now=datetime(2030, 1, 1))] == ["tls-cert-expiring"]
    assert [f["key"] for f in vuln.check_tls(port, now=datetime(2030, 2, 1))] == ["tls-cert-expired"]


def test_cpe_and_nvd_parsing():
    assert cpe22_to_23("cpe:/a:apache:http_server:2.4.49") == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    assert cpe22_to_23("cpe:/a:apache:http_server") is None          # no version, no lookup
    assert cpe22_to_23("cpe:/o:linux:linux_kernel") is None
    assert cpe22_to_23("cpe:/a:x:y:1.0&evil=1") is None
    assert severity_from_score(9.8) == "critical" and severity_from_score(5.0) == "medium"
    items = parse_nvd({"vulnerabilities": [
        {"cve": {"id": "CVE-2021-0001", "published": "2021-01-01T00:00", "descriptions": [{"lang": "en", "value": "low one"}],
                 "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 3.1}}]}}},
        {"cve": {"id": "CVE-2021-41773", "published": "2021-10-05T00:00", "descriptions": [{"lang": "en", "value": "path traversal"}],
                 "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8}}]}}},
        {"cve": {"id": "CVE-2021-9999", "vulnStatus": "Rejected"}},
    ]})
    assert [i["id"] for i in items] == ["CVE-2021-41773", "CVE-2021-0001"]


def test_known_cve_finding_is_marked_potential():
    class Client:
        def lookup(self, cpe):
            return [{"id": "CVE-2021-41773", "cvss": 9.8, "severity": "critical", "summary": "x", "published": "2021"}]
    port = http_port()
    port.update(cpe=["cpe:/a:apache:http_server:2.4.49"], product="Apache httpd", version="2.4.49")
    finding = vuln.check_cves(port, Client())[0]
    assert finding["confidence"] == "potential" and finding["severity"] == "critical" and finding["cvss"] == 9.8
    summary = vuln.summarise([{"ports": [port], "findings": [finding]}])
    assert summary["rating_level"] == "critical" and summary["score"] == 20   # potential findings weigh half
