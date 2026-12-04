import io
import json
import re
import time

import pyotp
from pypdf import PdfReader

from conftest import ADMIN_PASSWORD, USER_PASSWORD, csrf_token, login, post, register
from nasst import db as database
from nasst.scanner import discovery, ports, vuln


# ----------------------------------------------------------------- basics

def test_pages_require_sign_in(client):
    for path in ["/dashboard", "/scans", "/reports/", "/account/", "/admin/", "/scan/ports"]:
        response = client.get(path)
        assert response.status_code == 302 and "/auth/login" in response.headers["Location"], path


def test_security_headers_and_cookie(client):
    response = client.get("/auth/login")
    assert "script-src 'self'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"
    response = login(client)
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_no_inline_script_or_style(admin_client):
    for path in ["/dashboard", "/scan/network", "/scan/ports", "/scan/vulnerability", "/scans",
                 "/reports/", "/account/", "/admin/", "/admin/users", "/admin/audit", "/admin/scans"]:
        html = admin_client.get(path).get_data(as_text=True)
        assert not re.search(r"<script(?![^>]*\bsrc=)", html), path
        assert " style=" not in html and "<style" not in html and " onclick=" not in html, path


def test_csrf_is_enforced(client):
    response = client.post("/auth/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert response.status_code == 302 and "/dashboard" not in response.headers["Location"]
    assert client.get("/dashboard").status_code == 302


def test_logout_needs_post(admin_client):
    assert admin_client.get("/auth/logout").status_code == 405
    assert post(admin_client, "/auth/logout", token_from="/dashboard").status_code == 302
    assert admin_client.get("/dashboard").status_code == 302


# --------------------------------------------------------------- accounts

def test_register_login_and_password_policy(client):
    weak = register(client, password="short")
    assert weak.status_code == 200 and b"at least 12 characters" in weak.data
    assert b"must not contain your username" in register(client, password="Analyst-Is-Here-99").data
    assert register(client).status_code == 302
    assert b"already in use" in register(client, email="other@example.com").data
    assert login(client, "analyst", "wrong-password").status_code == 200
    assert login(client, "ANALYST@example.com", USER_PASSWORD).status_code == 302   # email, any case
    assert client.get("/dashboard").status_code == 200
    assert client.get("/admin/").status_code == 403


def test_open_redirect_is_blocked(client):
    response = post(client, "/auth/login", {"username": "admin", "password": ADMIN_PASSWORD,
                                            "next": "//evil.example/x"})
    assert response.headers["Location"].endswith("/dashboard")
    post(client, "/auth/logout", token_from="/dashboard")
    response = post(client, "/auth/login", {"username": "admin", "password": ADMIN_PASSWORD, "next": "/scans"})
    assert response.headers["Location"].endswith("/scans")


def test_lockout_after_repeated_failures(client):
    for _ in range(5):
        assert b"Incorrect username or password" in login(client, "admin", "nope-nope-nope").data
    locked = login(client, "admin", ADMIN_PASSWORD)
    assert locked.status_code == 200 and b"Too many failed attempts" in locked.data


def test_password_reset_flow(app, client, caplog):
    register(client)
    with caplog.at_level("WARNING"):
        response = post(client, "/auth/forgot", {"email": "analyst@example.com"}, follow_redirects=True)
    assert b"If that address belongs to an account" in response.data
    link = re.search(r"/auth/reset/([\w-]+)", caplog.text)
    assert link, "reset link is logged when SMTP is not configured"
    unknown = post(client, "/auth/forgot", {"email": "nobody@example.com"}, follow_redirects=True)
    assert b"If that address belongs to an account" in unknown.data          # no account enumeration
    path = link.group(0)
    assert b"at least 12" in post(client, path, {"password": "weak", "confirm_password": "weak"}).data
    new = "Brand-New-Secret-2026"
    assert post(client, path, {"password": new, "confirm_password": new}).status_code == 302
    assert client.get(path).status_code == 302                               # token is single use
    assert login(client, "analyst", USER_PASSWORD).status_code == 200
    assert login(client, "analyst", new).status_code == 302
    assert client.get("/auth/reset/not-a-real-token").status_code == 302


def test_change_password_signs_out_other_devices(app, user_client):
    second = app.test_client()
    login(second, "analyst", USER_PASSWORD)
    assert second.get("/dashboard").status_code == 200
    new = "Another-Good-Pass-77"
    response = post(user_client, "/account/password", {"current_password": USER_PASSWORD, "password": new,
                                                       "confirm_password": new}, token_from="/account/password")
    assert response.status_code == 302
    assert user_client.get("/dashboard").status_code == 200
    assert second.get("/dashboard").status_code == 302


def test_two_factor_full_cycle(app, user_client):
    page = user_client.get("/2fa/setup").get_data(as_text=True)
    secret = re.search(r'id="secret">([A-Z2-7 ]+)<', page).group(1).replace(" ", "")
    assert b"not valid" in post(user_client, "/2fa/setup", {"code": "000000"}, token_from="/2fa/setup").data
    done = post(user_client, "/2fa/setup", {"code": pyotp.TOTP(secret).now()}, token_from="/2fa/setup")
    codes = re.findall(r"<span>([A-Z2-9]{5}-[A-Z2-9]{5})</span>", done.get_data(as_text=True))
    assert len(codes) == 10
    with app.app_context():                                    # secrets and codes are not stored in clear
        conn = database.connect(app.config)
        assert secret not in conn.execute("SELECT secret_enc FROM two_factor").fetchone()[0]
        assert codes[0].replace("-", "") not in [r[0] for r in conn.execute("SELECT code_hash FROM backup_codes")]
        conn.close()

    fresh = app.test_client()
    step1 = login(fresh, "analyst", USER_PASSWORD)
    assert "/2fa/verify" in step1.headers["Location"]
    assert fresh.get("/dashboard").status_code == 302          # password alone is not enough
    assert fresh.get("/scans").status_code == 302
    # the code that enabled 2FA was already used: replay is refused
    assert b"not valid" in post(fresh, "/2fa/verify", {"code": pyotp.TOTP(secret).now()}, token_from="/2fa/verify").data
    ok = post(fresh, "/2fa/verify?method=backup", {"code": codes[0]}, token_from="/2fa/verify")
    assert ok.status_code == 302 and fresh.get("/dashboard").status_code == 200

    again = app.test_client()
    login(again, "analyst", USER_PASSWORD)
    assert b"not valid" in post(again, "/2fa/verify?method=backup", {"code": codes[0]}, token_from="/2fa/verify").data

    assert b"Incorrect password" in post(user_client, "/2fa/disable", {"password": "wrong"},
                                         token_from="/account/", follow_redirects=True).data
    post(user_client, "/2fa/disable", {"password": USER_PASSWORD}, token_from="/account/")
    plain = app.test_client()
    assert "/dashboard" in login(plain, "analyst", USER_PASSWORD).headers["Location"]


# ------------------------------------------------------------------ admin

def test_admin_user_management(app, admin_client, user_client):
    created = post(admin_client, "/admin/users/create", {"username": "newbie", "email": "newbie@example.com",
                                                         "role": "user"}, token_from="/admin/users", follow_redirects=True)
    temp = re.search(r"Temporary password: (\S+)", created.get_data(as_text=True)).group(1)
    newbie = app.test_client()
    assert login(newbie, "newbie", temp).status_code == 302
    forced = newbie.get("/dashboard")
    assert forced.status_code == 302 and "/account/password" in forced.headers["Location"]

    with app.app_context():
        conn = database.connect(app.config)
        ids = {r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM users")}
        conn.close()
    # the only administrator cannot demote, disable or delete themselves
    for path, data in [("/admin/users/update", {"user_id": ids["admin"], "email": "a@b.co", "role": "user", "is_active": "on"}),
                       ("/admin/users/delete", {"user_id": ids["admin"]})]:
        post(admin_client, path, data, token_from="/admin/users")
    assert admin_client.get("/admin/").status_code == 200
    # an analyst cannot reach admin actions
    assert post(user_client, "/admin/users/delete", {"user_id": ids["newbie"]}, token_from="/dashboard").status_code == 403
    # disabling signs the user out at once
    post(admin_client, "/admin/users/update", {"user_id": ids["analyst"], "email": "analyst@example.com", "role": "user"},
         token_from="/admin/users")
    assert user_client.get("/dashboard").status_code == 302
    post(admin_client, "/admin/users/delete", {"user_id": ids["newbie"]}, token_from="/admin/users")
    assert b"newbie@example.com" not in admin_client.get("/admin/users").data
    assert b"admin.user_deleted" in admin_client.get("/admin/audit").data


# ------------------------------------------------------------------ scans

def fake_run_nmap(args, targets, config, ctx=None, **kwargs):
    host = {"ip": "127.0.0.1", "mac": "", "vendor": "", "hostnames": ["localhost"], "state": "up", "reason": "",
            "extraports": [{"state": "closed", "count": 98}], "os": [], "hostscripts": {}, "ports": []}
    if "-sn" not in args:
        host["ports"] = [
            {"port": 23, "protocol": "tcp", "state": "open", "reason": "syn-ack", "service": "telnet", "product": "",
             "version": "", "extrainfo": "", "tunnel": "", "cpe": [], "scripts": {}},
            {"port": 8080, "protocol": "tcp", "state": "open", "reason": "syn-ack", "service": "unknown",
             "product": "=cmd|' /C calc'!A0", "version": "", "extrainfo": "", "tunnel": "", "cpe": [], "scripts": {}},
        ]
    return [host]


def start_scan(client, path, data):
    data = dict(data, authorised="on")
    response = post(client, path, data, token_from=path)
    assert response.status_code == 302, response.get_data(as_text=True)[:400]
    return response.headers["Location"].rsplit("/", 1)[1]


def wait_for(client, scan_id):
    for _ in range(100):
        status = client.get(f"/scans/{scan_id}/status").get_json()
        if status["status"] not in ("queued", "running"):
            return status
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def patch_nmap(monkeypatch):
    for module in (discovery, ports, vuln):
        monkeypatch.setattr(module, "run_nmap", fake_run_nmap)


def test_scan_validation(admin_client):
    path = "/scan/ports"
    no_consent = post(admin_client, path, {"target": "127.0.0.1", "ports": "top100"}, token_from=path)
    assert no_consent.status_code == 400 and b"Confirm that you are authorised" in no_consent.data
    for target in ["8.8.8.8", "127.0.0.1 --script vuln", "-iL /etc/shadow"]:
        bad = post(admin_client, path, {"target": target, "ports": "top100", "authorised": "on"}, token_from=path)
        assert bad.status_code == 400, target
    bad_ports = post(admin_client, path, {"target": "127.0.0.1", "ports": "custom", "custom_ports": "80;id",
                                          "authorised": "on"}, token_from=path)
    assert bad_ports.status_code == 400 and b"not a valid port" in bad_ports.data
    assert b"No scans match" in admin_client.get("/scans").data          # nothing was queued


def test_scan_lifecycle_exports_and_isolation(app, admin_client, user_client, monkeypatch):
    patch_nmap(monkeypatch)
    network_id = start_scan(user_client, "/scan/network", {"target": "127.0.0.1", "mode": "quick"})
    assert wait_for(user_client, network_id)["status"] == "completed"
    port_id = start_scan(user_client, "/scan/ports", {"target": "127.0.0.1", "ports": "custom", "custom_ports": "23,8080",
                                                      "scan_type": "connect", "service_detection": "on"})
    assert wait_for(user_client, port_id)["status"] == "completed"
    vuln_id = start_scan(user_client, "/scan/vulnerability", {"target": "127.0.0.1", "ports": "top100"})
    assert wait_for(user_client, vuln_id)["status"] == "completed"

    page = user_client.get(f"/scans/{vuln_id}").get_data(as_text=True)
    assert "Telnet service is reachable" in page and "High risk" in page
    assert "localhost" in user_client.get(f"/scans/{network_id}").get_data(as_text=True)
    assert "telnet" in user_client.get(f"/scans/{port_id}").get_data(as_text=True)
    for path in ["/dashboard", "/scans", "/scans?type=port&status=completed"]:
        assert user_client.get(path).status_code == 200

    csv_text = user_client.get(f"/scans/{port_id}/export.csv").get_data(as_text=True)
    assert "'=cmd" in csv_text                                   # formula injection is neutralised
    exported = json.loads(user_client.get(f"/scans/{vuln_id}/export.json").data)
    assert exported["result"]["summary"]["severity"]["high"] == 1

    # another analyst cannot see, export, cancel or delete it; an administrator can read it
    stranger = app.test_client()
    register(stranger, "stranger", "stranger@example.com")
    login(stranger, "stranger", USER_PASSWORD)
    for path in [f"/scans/{vuln_id}", f"/scans/{vuln_id}/status", f"/scans/{vuln_id}/export.csv"]:
        assert stranger.get(path).status_code == 404
    assert post(stranger, f"/scans/{vuln_id}/delete", token_from="/dashboard").status_code == 404
    assert post(stranger, f"/reports/create/{vuln_id}", token_from="/dashboard").status_code == 404
    assert admin_client.get(f"/scans/{vuln_id}").status_code == 200
    assert post(admin_client, f"/scans/{vuln_id}/delete", token_from="/dashboard").status_code == 404
    assert b"analyst" in admin_client.get("/admin/scans").data

    assert post(user_client, f"/scans/{network_id}/delete", token_from="/dashboard").status_code == 302
    assert user_client.get(f"/scans/{network_id}").status_code == 404


def test_reports_encrypted_and_private(app, user_client, monkeypatch):
    patch_nmap(monkeypatch)
    scan_id = start_scan(user_client, "/scan/vulnerability", {"target": "127.0.0.1", "ports": "top100"})
    wait_for(user_client, scan_id)
    detail = f"/scans/{scan_id}"
    short = post(user_client, f"/reports/create/{scan_id}", {"protect": "on", "password": "abc", "confirm_password": "abc"},
                 token_from=detail, follow_redirects=True)
    assert b"at least 8 characters" in short.data
    saved = post(user_client, f"/reports/create/{scan_id}", {"protect": "on", "password": "report-pass-1",
                                                             "confirm_password": "report-pass-1"}, token_from=detail)
    report_id = re.search(r"new=([0-9a-f]{32})", saved.headers["Location"]).group(1)
    pdf = user_client.get(f"/reports/{report_id}/download")
    assert pdf.mimetype == "application/pdf" and "attachment" in pdf.headers["Content-Disposition"]
    reader = PdfReader(io.BytesIO(pdf.data))
    assert reader.is_encrypted and not reader.decrypt("wrong")
    assert reader.decrypt("report-pass-1")
    assert "Telnet service is reachable" in "".join(page.extract_text() for page in reader.pages)

    plain = post(user_client, f"/reports/create/{scan_id}", {}, token_from=detail)
    plain_id = re.search(r"new=([0-9a-f]{32})", plain.headers["Location"]).group(1)
    assert not PdfReader(io.BytesIO(user_client.get(f"/reports/{plain_id}/download").data)).is_encrypted

    stranger = app.test_client()
    register(stranger, "stranger", "stranger@example.com")
    login(stranger, "stranger", USER_PASSWORD)
    assert stranger.get(f"/reports/{report_id}/download").status_code == 404
    assert stranger.get("/reports/..%2F..%2Fnasst.db/download").status_code == 404
    assert post(stranger, f"/reports/{report_id}/delete", token_from="/dashboard").status_code == 404

    files = list((app.config["REPORTS_DIR"]).rglob("*.pdf"))
    assert len(files) == 2
    post(user_client, f"/reports/{report_id}/delete", token_from="/reports/")
    post(user_client, f"/reports/{plain_id}/delete", token_from="/reports/")
    assert not list((app.config["REPORTS_DIR"]).rglob("*.pdf"))


def test_failed_scan_reports_the_reason(user_client, monkeypatch):
    from nasst.scanner.nmap_runner import NmapError

    def broken(*args, **kwargs):
        raise NmapError("nmap is not installed. Install it with: sudo apt install nmap")
    monkeypatch.setattr(discovery, "run_nmap", broken)
    scan_id = start_scan(user_client, "/scan/network", {"target": "127.0.0.1"})
    assert wait_for(user_client, scan_id)["status"] == "failed"
    assert b"sudo apt install nmap" in user_client.get(f"/scans/{scan_id}").data
