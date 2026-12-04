"""Vulnerability assessment.

Every finding is backed by something the scan actually observed:

* confirmed - a check saw the weakness directly (anonymous FTP accepted the
  login, the server negotiated TLS 1.0, a security header is absent, ...)
* exposure  - a risky service is reachable from the scanner
* potential - the detected product version has CVEs recorded in the NVD; the
  host may already be patched (distributions back-port fixes), so verify.

Nothing here exploits a target or guesses credentials.
"""
from __future__ import annotations

import ipaddress
import re
import warnings
from datetime import datetime, timedelta, timezone

import requests

from .cve import CveClient, severity_from_score
from .nmap_runner import ScanCancelled, ScanContext, is_privileged, run_nmap
from .ports import clean_port
from .targets import TargetSpec

SEVERITIES = ["critical", "high", "medium", "low", "info"]
WEIGHTS = {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}
NSE_SCRIPTS = "ssl-cert,ssl-enum-ciphers,ftp-anon,ssh2-enum-algos,smb-protocols,smb2-security-mode"
HTTP_SERVICES = {"http", "https", "http-alt", "https-alt", "http-proxy", "http-mgmt"}

# (service names, ports, severity, key, title, description, recommendation)
EXPOSURE_RULES = [
    ({"telnet"}, {23}, "high", "telnet",
     "Telnet service is reachable",
     "Telnet sends everything, including usernames and passwords, without encryption. "
     "Anyone who can observe the traffic can read or take over a session.",
     "Turn Telnet off and administer the device over SSH."),
    ({"ftp"}, {21}, "medium", "ftp-cleartext",
     "FTP service sends credentials in clear text",
     "Plain FTP has no encryption, so logins and files can be read in transit.",
     "Replace FTP with SFTP or FTPS, or restrict it to a trusted management network."),
    ({"login", "shell", "exec", "rlogin", "rsh", "rexec"}, set(), "high", "r-services",
     "Berkeley r-service is reachable",
     "rlogin, rsh and rexec are unencrypted and trust the client's address for authentication.",
     "Remove the r-services and use SSH."),
    ({"tftp"}, set(), "medium", "tftp",
     "TFTP service is reachable",
     "TFTP has no authentication. Anyone who can reach it may read or overwrite files it serves.",
     "Turn TFTP off, or limit it to the provisioning network that needs it."),
    ({"microsoft-ds", "netbios-ssn"}, {445, 139}, "medium", "smb",
     "SMB file sharing is reachable",
     "Windows file sharing is a frequent target for worms and credential-relay attacks when it is "
     "reachable beyond the hosts that need it.",
     "Block ports 139 and 445 at the firewall for everything except the clients that use the shares."),
    ({"ms-wbt-server"}, {3389}, "medium", "rdp",
     "Remote Desktop is reachable",
     "Exposed RDP is a common entry point for password guessing and for RDP protocol flaws.",
     "Put RDP behind a VPN or gateway, require Network Level Authentication and enable account lockout."),
    ({"vnc", "vnc-http"}, {5900, 5901}, "medium", "vnc",
     "VNC remote control is reachable",
     "VNC is often configured with a weak password or none, and many versions do not encrypt the session.",
     "Tunnel VNC through SSH or a VPN and require a strong password."),
    ({"mysql", "postgresql", "ms-sql-s", "oracle-tns", "mongodb", "mongod", "redis", "memcached",
      "couchdb", "cassandra", "elasticsearch"}, {3306, 5432, 1433, 1521, 27017, 6379, 11211},
     "medium", "database",
     "Database service is reachable over the network",
     "Database ports should normally answer only to the application servers that use them. "
     "Several of these products ship without authentication by default.",
     "Bind the database to localhost or a private interface, firewall the port and require authentication."),
    ({"docker"}, {2375}, "high", "docker-api",
     "Docker API is reachable without TLS",
     "The unencrypted Docker API on port 2375 gives full control of the host to anyone who can connect.",
     "Disable the TCP socket, or protect it with mutual TLS on port 2376."),
    ({"snmp"}, set(), "medium", "snmp",
     "SNMP service is reachable",
     "SNMP versions 1 and 2c protect device information with a clear-text community string only.",
     "Use SNMPv3 with authentication and encryption, and restrict access to the monitoring server."),
    ({"X11"}, set(), "medium", "x11",
     "X11 display server is reachable",
     "An open X server lets remote clients capture the screen and keystrokes.",
     "Disable TCP listening for X11 and forward it through SSH when needed."),
    ({"msrpc"}, {135}, "low", "msrpc",
     "Microsoft RPC endpoint mapper is reachable",
     "The endpoint mapper reveals which RPC services a Windows host offers.",
     "Block port 135 from networks that do not need it."),
    ({"rpcbind", "nfs"}, {111, 2049}, "low", "rpc-nfs",
     "RPC / NFS service is reachable",
     "rpcbind and NFS expose file-sharing services that are often loosely restricted.",
     "Limit NFS exports to named hosts and firewall ports 111 and 2049."),
]

WEAK_SSH = {
    "kex_algorithms": {"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1"},
    "server_host_key_algorithms": {"ssh-dss"},
    "encryption_algorithms": {"arcfour", "arcfour128", "arcfour256", "3des-cbc", "blowfish-cbc",
                              "cast128-cbc", "des-cbc", "none"},
    "mac_algorithms": {"hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com",
                       "hmac-md5-96-etm@openssh.com", "none"},
}
LEGACY_SSH = {
    "encryption_algorithms": {"aes128-cbc", "aes192-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se"},
    "mac_algorithms": {"hmac-sha1-96", "hmac-sha1-96-etm@openssh.com", "umac-64@openssh.com"},
}
WEAK_CIPHER_RE = re.compile(r"RC4|3DES|_DES_|NULL|EXPORT|anon|_MD5", re.IGNORECASE)
SECURITY_HEADERS = {
    "Content-Security-Policy": "limits where scripts and other content may load from (defence against XSS)",
    "X-Content-Type-Options": "stops browsers from guessing content types",
    "X-Frame-Options": "stops other sites from framing the page (clickjacking)",
    "Referrer-Policy": "controls how much of the address is sent to other sites",
}


def _service_label(port: dict) -> str:
    name = port.get("service") or "unknown"
    return f"ssl/{name}" if port.get("tunnel") == "ssl" and not name.startswith("https") else name


def make_finding(key, title, severity, port, description, recommendation, evidence="",
                 confidence="confirmed", references=None, cvss=None) -> dict:
    return {
        "key": key, "title": title, "severity": severity, "confidence": confidence,
        "port": port["port"] if port else None,
        "protocol": port["protocol"] if port else "",
        "service": _service_label(port) if port else "host",
        "description": description, "evidence": evidence[:1200], "recommendation": recommendation,
        "references": references or [], "cvss": cvss,
    }


def _cve_ref(cve_id: str) -> dict:
    return {"label": cve_id, "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}


# ------------------------------------------------------------------ rule checks

def check_exposure(port: dict) -> list[dict]:
    service = (port["service"] or "").strip()
    findings = []
    for services, ports, severity, key, title, description, recommendation in EXPOSURE_RULES:
        name_known = service not in ("", "unknown", "tcpwrapped")
        if service in services or (not name_known and port["port"] in ports):
            findings.append(make_finding(
                key, title, severity, port, description, recommendation,
                evidence=f"Port {port['port']}/{port['protocol']} is open and identified as "
                         f"{' '.join(x for x in (service or 'unknown', port['product'], port['version']) if x)}.",
                confidence="exposure"))
    return findings


def check_ftp(port: dict) -> list[dict]:
    script = port["scripts"].get("ftp-anon")
    if script and "anonymous ftp login allowed" in script["output"].lower():
        return [make_finding(
            "ftp-anonymous", "Anonymous FTP login is allowed", "high", port,
            "The FTP server accepts logins without a password, so anyone on the network can list "
            "and download what it shares - and upload, if any directory is writable.",
            "Disable anonymous access unless the server is meant to be a public download site.",
            evidence=script["output"])]
    return []


def check_ssh(port: dict) -> list[dict]:
    findings = []
    if "protocol 1" in (port["extrainfo"] or "").lower():
        findings.append(make_finding(
            "ssh-protocol-1", "SSH protocol version 1 is supported", "high", port,
            "SSH-1 has design flaws that allow session hijacking and is long obsolete.",
            "Allow protocol 2 only.", evidence=port["extrainfo"]))
    script = port["scripts"].get("ssh2-enum-algos")
    data = script["data"] if script and isinstance(script["data"], dict) else {}
    weak, legacy = [], []
    for group, names in WEAK_SSH.items():
        weak += [name for name in data.get(group, []) if name in names]
    for group, names in LEGACY_SSH.items():
        legacy += [name for name in data.get(group, []) if name in names]
    if weak:
        findings.append(make_finding(
            "ssh-weak-algorithms", "SSH server offers broken cryptographic algorithms", "medium", port,
            "The server still accepts algorithms that are considered broken. A client that is tricked "
            "into choosing them gets a connection that can be decrypted or tampered with.",
            "Remove these algorithms from KexAlgorithms, Ciphers, MACs and HostKeyAlgorithms in sshd_config.",
            evidence="Offered: " + ", ".join(sorted(set(weak + legacy)))))
    elif legacy:
        findings.append(make_finding(
            "ssh-legacy-algorithms", "SSH server offers legacy algorithms", "low", port,
            "CBC-mode ciphers and truncated MACs are deprecated and have known theoretical attacks.",
            "Prefer AES-GCM, ChaCha20-Poly1305 or AES-CTR ciphers with SHA-2 MACs.",
            evidence="Offered: " + ", ".join(sorted(set(legacy))),
            references=[_cve_ref("CVE-2008-5161")]))
    return findings


def _parse_cert_date(value: str) -> datetime | None:
    for pattern in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value[:25], pattern).replace(tzinfo=None)
        except (ValueError, TypeError):
            continue
    return None


def check_tls(port: dict, now: datetime | None = None) -> list[dict]:
    findings = []
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)

    ciphers = port["scripts"].get("ssl-enum-ciphers")
    data = ciphers["data"] if ciphers and isinstance(ciphers["data"], dict) else {}
    protocols = [name for name in data if name.startswith(("SSLv", "TLSv"))]
    if "SSLv3" in protocols or "SSLv2" in protocols:
        findings.append(make_finding(
            "tls-sslv3", "Obsolete SSL protocol is enabled", "high", port,
            "SSL 2.0 and 3.0 are broken. SSL 3.0 is open to the POODLE attack, which lets an attacker "
            "on the network decrypt parts of a session.",
            "Disable SSLv2 and SSLv3; allow TLS 1.2 and TLS 1.3 only.",
            evidence="Server accepts: " + ", ".join(sorted(protocols)),
            references=[_cve_ref("CVE-2014-3566")]))
    old = [name for name in protocols if name in ("TLSv1.0", "TLSv1.1")]
    if old:
        findings.append(make_finding(
            "tls-old-version", "Deprecated TLS versions are enabled", "medium", port,
            "TLS 1.0 and 1.1 were formally deprecated in 2021 (RFC 8996) and are no longer accepted "
            "by current browsers or by standards such as PCI DSS.",
            "Disable TLS 1.0 and 1.1; allow TLS 1.2 and TLS 1.3 only.",
            evidence="Server accepts: " + ", ".join(sorted(protocols))))
    weak = set()
    for protocol in protocols:
        section = data.get(protocol)
        for cipher in (section.get("ciphers", []) if isinstance(section, dict) else []):
            name = cipher.get("name", "") if isinstance(cipher, dict) else ""
            if WEAK_CIPHER_RE.search(name):
                weak.add(name)
    if weak:
        refs = [_cve_ref("CVE-2016-2183")] if any("3DES" in name for name in weak) else []
        findings.append(make_finding(
            "tls-weak-ciphers", "Weak TLS cipher suites are accepted", "medium", port,
            "The server accepts cipher suites built on RC4, 3DES, export-grade or unauthenticated "
            "algorithms, which can be broken with practical effort.",
            "Restrict the cipher list to AEAD suites (AES-GCM, ChaCha20-Poly1305) with forward secrecy.",
            evidence="Weak suites: " + ", ".join(sorted(weak)[:12]), references=refs))

    cert = port["scripts"].get("ssl-cert")
    info = cert["data"] if cert and isinstance(cert["data"], dict) else {}
    if info:
        subject = info.get("subject") or {}
        issuer = info.get("issuer") or {}
        name = subject.get("commonName", "") if isinstance(subject, dict) else ""
        validity = info.get("validity") or {}
        not_after = _parse_cert_date(validity.get("notAfter", "")) if isinstance(validity, dict) else None
        if not_after and not_after < now:
            findings.append(make_finding(
                "tls-cert-expired", "TLS certificate has expired", "high", port,
                "Clients will show a security warning or refuse to connect, and users who are taught "
                "to click through warnings are easier to intercept.",
                "Renew the certificate and automate renewal.",
                evidence=f"Certificate for '{name}' expired on {not_after:%Y-%m-%d}."))
        elif not_after and not_after < now + timedelta(days=30):
            findings.append(make_finding(
                "tls-cert-expiring", "TLS certificate expires within 30 days", "low", port,
                "The service will start failing certificate checks when the certificate lapses.",
                "Renew the certificate before it expires.",
                evidence=f"Certificate for '{name}' expires on {not_after:%Y-%m-%d}."))
        if subject and subject == issuer:
            findings.append(make_finding(
                "tls-self-signed", "TLS certificate is self-signed", "low", port,
                "Clients cannot verify who they are talking to, so an attacker on the network can "
                "present their own certificate without being noticed.",
                "Use a certificate from a trusted or internal certificate authority.",
                evidence=f"Subject and issuer are both '{name or 'unnamed'}'."))
        pubkey = info.get("pubkey") or {}
        try:
            bits = int(pubkey.get("bits", 0)) if isinstance(pubkey, dict) else 0
        except (TypeError, ValueError):
            bits = 0
        if isinstance(pubkey, dict) and pubkey.get("type") == "rsa" and 0 < bits < 2048:
            findings.append(make_finding(
                "tls-weak-key", "TLS certificate uses a short RSA key", "medium", port,
                "RSA keys shorter than 2048 bits can be factored with attainable resources.",
                "Reissue the certificate with a 2048-bit (or longer) RSA key or an ECDSA key.",
                evidence=f"{bits}-bit RSA key."))
        signature = (info.get("sig_algo") or "").lower()
        if signature.startswith(("sha1", "md5")):
            findings.append(make_finding(
                "tls-weak-signature", "TLS certificate is signed with a weak hash", "medium", port,
                "SHA-1 and MD5 signatures can be forged through hash collisions.",
                "Reissue the certificate with a SHA-256 signature.",
                evidence=f"Signature algorithm: {info.get('sig_algo')}."))
    return findings


def check_smb(host: dict, port: dict | None) -> list[dict]:
    findings = []
    protocols = host["hostscripts"].get("smb-protocols")
    if protocols and "smbv1" in protocols["output"].lower():
        findings.append(make_finding(
            "smb-v1", "SMB version 1 is enabled", "high", port,
            "SMBv1 is obsolete and was the entry point for the EternalBlue exploit used by WannaCry "
            "and NotPetya. It should not be enabled on any current system.",
            "Disable SMBv1 and make sure the March 2017 Windows security updates (MS17-010) are installed.",
            evidence=protocols["output"], references=[_cve_ref("CVE-2017-0144")]))
    signing = host["hostscripts"].get("smb2-security-mode")
    if signing and "not required" in signing["output"].lower():
        findings.append(make_finding(
            "smb-signing", "SMB message signing is not required", "medium", port,
            "Without mandatory signing, an attacker on the network can relay or modify SMB sessions "
            "(NTLM relay).",
            "Require SMB signing on servers and clients through group policy.",
            evidence=signing["output"]))
    return findings


def is_http(port: dict) -> bool:
    service = (port["service"] or "").lower()
    return service in HTTP_SERVICES or "http" in service or "httpd" in (port["product"] or "").lower()


def is_tls(port: dict) -> bool:
    return port["tunnel"] == "ssl" or (port["service"] or "").lower().startswith("https")


def check_http(ip: str, port: dict, hostname: str = "", fetch=None) -> list[dict]:
    """Request the front page once and look at the response headers."""
    scheme = "https" if is_tls(port) else "http"
    host = f"[{ip}]" if ":" in ip else ip
    url = f"{scheme}://{host}:{port['port']}/"
    headers = {"User-Agent": "NASST-Scanner/2.0 (security assessment)"}
    if hostname:
        headers["Host"] = hostname
    try:
        if fetch is not None:
            response = fetch(url, headers)
        else:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # self-signed certificates are expected here
                response = requests.get(url, headers=headers, timeout=6, verify=False,
                                        allow_redirects=False, stream=True)
                response.close()
    except requests.RequestException:
        return []

    findings = []
    got = {key.lower(): value for key, value in response.headers.items()}
    missing = [name for name in SECURITY_HEADERS if name.lower() not in got]
    if "x-frame-options" not in got and "frame-ancestors" in got.get("content-security-policy", ""):
        missing = [name for name in missing if name != "X-Frame-Options"]
    if scheme == "https" and "strict-transport-security" not in got:
        missing.insert(0, "Strict-Transport-Security")
    if missing and response.status_code < 500:
        findings.append(make_finding(
            "http-headers", "Web server is missing security headers", "low", port,
            "These response headers switch on browser protections. Without them the site is easier "
            "to attack through cross-site scripting, clickjacking or downgrade to HTTP.",
            "Add the missing headers in the web server or application configuration.",
            evidence=f"GET {url} returned {response.status_code}. Missing: " + ", ".join(missing) + "."))

    location = got.get("location", "")
    if scheme == "http" and not location.lower().startswith("https://") and response.status_code < 400:
        findings.append(make_finding(
            "http-no-tls", "Web content is served over unencrypted HTTP", "low", port,
            "Pages and anything users submit travel in clear text and can be read or altered in transit.",
            "Serve the site over HTTPS and redirect HTTP requests to it.",
            evidence=f"GET {url} returned {response.status_code} without redirecting to HTTPS."))

    disclosed = [f"{name}: {got[name.lower()]}" for name in ("Server", "X-Powered-By", "X-AspNet-Version")
                 if name.lower() in got and re.search(r"\d", got[name.lower()])]
    if disclosed:
        findings.append(make_finding(
            "http-version-disclosure", "Web server reveals its software version", "info", port,
            "Exact version numbers help an attacker pick exploits that match the server.",
            "Hide version details (for example ServerTokens Prod in Apache, server_tokens off in nginx).",
            evidence="; ".join(disclosed)))

    cookies = response.headers.get("Set-Cookie", "")
    if cookies:
        lowered = cookies.lower()
        flags = [flag for flag, present in (("HttpOnly", "httponly" in lowered),
                                            ("Secure", "secure" in lowered or scheme == "http"),
                                            ("SameSite", "samesite" in lowered)) if not present]
        if flags:
            findings.append(make_finding(
                "http-cookie-flags", "Cookie is set without protective flags", "low", port,
                "Cookies without HttpOnly, Secure or SameSite are easier to steal through script "
                "injection, network interception or cross-site requests.",
                "Set HttpOnly, Secure and SameSite on session cookies.",
                evidence="Missing: " + ", ".join(flags) + "."))
    return findings


def check_cves(port: dict, client: CveClient) -> list[dict]:
    """One finding per service that has CVEs recorded against its exact version."""
    for cpe in port["cpe"]:
        items = client.lookup(cpe)
        if not items:
            continue
        top = items[:5]
        highest = top[0]["cvss"]
        product = " ".join(x for x in (port["product"], port["version"]) if x) or cpe
        listing = "\n".join(
            f"{item['id']} (CVSS {item['cvss'] if item['cvss'] is not None else 'n/a'}) {item['summary'][:160]}"
            for item in top)
        return [make_finding(
            "known-cves",
            f"{product}: {len(items)} known CVE{'s' if len(items) != 1 else ''} for this version",
            severity_from_score(highest), port,
            f"The NVD lists {len(items)} vulnerabilities for the version that this service reports. "
            "This is a version match, not a test: the host may already carry vendor patches, "
            "so confirm the patch level before treating it as vulnerable.",
            f"Update {port['product'] or 'the service'} to the latest supported release, "
            "or confirm that the vendor's security patches are installed.",
            evidence=f"Detected {cpe}\n{listing}", confidence="potential",
            references=[_cve_ref(item["id"]) for item in top], cvss=highest)]
    return []


# ------------------------------------------------------------------------ scan

def summarise(hosts: list[dict]) -> dict:
    counts = {severity: 0 for severity in SEVERITIES}
    score = 0.0
    for host in hosts:
        for finding in host["findings"]:
            counts[finding["severity"]] += 1
            score += WEIGHTS[finding["severity"]] * (0.5 if finding["confidence"] == "potential" else 1)
    rating = next((severity for severity in SEVERITIES if counts[severity]), "none")
    return {
        "hosts_up": len(hosts),
        "open_ports": sum(len(host["ports"]) for host in hosts),
        "findings": sum(counts.values()),
        "severity": counts,
        "rating": {"none": "No issues found", "info": "Informational"}.get(rating, rating.capitalize()),
        "rating_level": rating,
        "score": int(min(100, round(score))),
    }


def analyse_host(host: dict, hostname: str = "", cve_client: CveClient | None = None,
                 http_fetch=None, active_http: bool = True) -> list[dict]:
    findings = []
    smb_port = None
    for port in host["ports"]:
        if port["state"] != "open":
            continue
        findings += check_exposure(port)
        findings += check_ftp(port)
        if port["service"] == "ssh":
            findings += check_ssh(port)
        findings += check_tls(port)
        if active_http and port["protocol"] == "tcp" and is_http(port):
            findings += check_http(host["ip"], port, hostname, http_fetch)
        if cve_client is not None:
            findings += check_cves(port, cve_client)
        if port["port"] == 445 or (port["port"] == 139 and smb_port is None):
            smb_port = port
    findings += check_smb(host, smb_port)
    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order[f["severity"]], f["port"] or 0, f["title"]))
    return findings


def run_vulnerability_scan(spec: TargetSpec, port_args: list[str], options: dict, config, conn,
                           ctx: ScanContext | None = None) -> dict:
    ctx = ctx or ScanContext()
    privileged = is_privileged(config)
    args = ["-sS" if privileged else "-sT", "-sV", "--version-intensity", "5", "-T4",
            "--script", NSE_SCRIPTS, "--script-timeout", "45s",
            "--host-timeout", f"{config['SCAN_TIMEOUT']}s"] + port_args
    if options.get("skip_ping"):
        args.append("-Pn")
    hosts = run_nmap(args, spec.nmap_targets, config, ctx, ipv6=spec.ipv6,
                     span=(2, 70), label="Detecting services")

    use_cve = bool(options.get("cve_lookup", True)) and config["CVE_LOOKUP"]
    client = CveClient(dict(config, CVE_LOOKUP=use_cve), conn)
    hostnames = {ip: name for name, ip in spec.resolved.items()}
    live = [host for host in hosts if host["state"] == "up"]
    results, notes = [], []
    for index, host in enumerate(sorted(live, key=lambda h: ipaddress.ip_address(h["ip"]))):
        if ctx.cancelled():
            raise ScanCancelled()
        ctx.progress(70 + 27 * index / max(1, len(live)), f"Checking {host['ip']} for weaknesses")
        findings = analyse_host(host, hostnames.get(host["ip"], ""), client)
        results.append({
            "ip": host["ip"],
            "hostname": host["hostnames"][0] if host["hostnames"] else hostnames.get(host["ip"], ""),
            "os": host["os"][0]["name"] if host["os"] else "",
            "ports": [clean_port(p) for p in host["ports"] if p["state"] == "open"],
            "findings": findings,
        })

    if not results:
        notes.append("No host answered. If the target blocks ping, run the scan again with "
                     "\"Skip host discovery\" turned on.")
    if any(ipaddress.ip_address(host["ip"]).is_loopback for host in results):
        notes.append("This scan ran over the loopback interface. Services that listen only on "
                     "localhost are listed here but cannot be reached from other machines.")
    cve_status = client.status()
    if cve_status["message"]:
        notes.append(cve_status["message"])
    return {
        "type": "vulnerability",
        "target": spec.display,
        "privileged": privileged,
        "hosts": results,
        "notes": notes,
        "cve": cve_status,
        "summary": summarise(results),
    }
