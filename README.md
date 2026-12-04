# NASST Scanner

NASST Scanner is a web application for checking the security of a local network.
It finds the devices on a network range, scans their ports, checks the services it
finds for weaknesses and known CVEs, and saves the results as PDF reports that can
be password protected.

It was built as my Bachelor final-year project (BSc (Hons) Computer Science with a
specialism in Cybersecurity, Asia Pacific University and De Montfort University).
Version 2.0 is a rewrite of the original submission with a new interface, a
background scan queue and a security review of the code.

![Dashboard](docs/dashboard.png)

![Vulnerability scan results](docs/vulnerability-scan.png)

> Scan only systems you own or have written permission to test. By default the app
> refuses any target outside private, loopback and link-local address ranges.

## Features

### Network discovery

Ping and ARP sweep of an address range. The detailed mode also probes the 100 most
common ports and guesses the operating system, so each device gets a type (router,
Linux server, Windows PC and so on). MAC addresses and vendors are shown when the
scanner has raw-socket access and sits on the same network segment.

### Port scan

TCP connect, SYN or UDP scans with service and version detection and optional OS
detection. Port lists can be a preset (common services, top 100, top 1,000, 1-1024,
all ports) or a custom list such as `22,80,8000-8100`.

### Vulnerability scan

Every finding comes with the evidence behind it and a fix. Findings fall into three
groups:

- Confirmed: a check saw the weakness. This covers old TLS and SSL versions, weak
  ciphers, expired, self-signed or weak certificates, broken SSH algorithms,
  anonymous FTP, SMBv1, missing SMB signing, missing HTTP security headers, cookie
  flags and software version disclosure.
- Reachable service: a risky service answered, for example Telnet, FTP, database
  servers, RDP, VNC or an open Docker API.
- Version match: the NVD lists CVEs for the product version that was detected. This
  needs internet access, and an `NVD_API_KEY` makes it faster.

The checks only observe and report. They never run exploits or try passwords.

### Reports and exports

A PDF report can be saved for any scan, optionally encrypted with AES-256 and a
password. Results also export to CSV and JSON.

### Accounts and administration

Registration with a password policy, two-factor authentication (TOTP) with backup
codes, a list of active sessions, password reset by e-mail and lockout after
repeated failed sign-ins. Administrators manage users, see every scan and read the
audit log.

Scans run in the background with a live progress bar and can be cancelled.

## Tech stack

Python 3.10+, Flask, SQLite (optional SQLCipher encryption), nmap, ReportLab for
PDFs, pyotp for two-factor codes and pytest for tests. The interface is plain HTML,
CSS and JavaScript with fonts and icons bundled, so it works with no internet
connection and loads nothing from a CDN.

## Quick start on Linux

```bash
git clone https://github.com/Abdo45ES/nasst-scanner.git
cd nasst-scanner
./scripts/install.sh          # installs nmap, creates .venv, installs Python packages
.venv/bin/python run.py       # starts the server on http://127.0.0.1:5000
```

Sign in as `admin`. The first password is generated for you and written to
`instance/initial_admin_password.txt`. The app asks you to change it at first
sign-in, and you should delete the file afterwards. To pick the first password
yourself, set `ADMIN_PASSWORD` in `.env` before the first start.

Manual setup, if you prefer:

```bash
sudo apt install nmap python3-venv
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
.venv/bin/python run.py
```

After the first setup, `./scripts/run_linux.sh` starts the app. Run it with `sudo`
for the full set of scan types. `python run.py --dev` starts Flask's development
server with auto-reload.

## Windows

1. Install Python 3.10 or newer from python.org (tick "Add python.exe to PATH") and
   nmap from nmap.org/download (keep Npcap ticked).
2. Double-click `scripts\run_windows.bat`. The first run creates `.venv` and
   installs the packages. After that it just starts the server.
3. Open http://127.0.0.1:5000 and sign in as `admin` with the password from
   `instance\initial_admin_password.txt`.

Run the script as Administrator to enable SYN and UDP scans and OS detection.
Without it the app uses TCP connect scans. The app was developed and tested on
Linux, and Windows support has had less testing.

## Scan privileges

nmap needs raw sockets for SYN scans, UDP scans, OS detection and MAC addresses.
Without them the app still works and uses TCP connect scans. There are three ways
to get the full feature set:

| Option | How | Notes |
| --- | --- | --- |
| Capabilities (recommended) | `./scripts/install.sh --setcap` | Gives nmap `cap_net_raw,cap_net_admin` and sets `NMAP_PRIVILEGED=true`. The web app itself stays unprivileged. |
| systemd | `scripts/nasst.service` | Uses `AmbientCapabilities`. Set `NMAP_PRIVILEGED=true` in `.env`. |
| Root | `sudo .venv/bin/python run.py` | Easiest, but the whole web app runs as root. Fine for a lab, not for a shared server. |

The dashboard shows the active mode under "This server".

## Configuration

All settings live in `.env` (copy `.env.example` to start). Restart the app after a
change.

| Setting | Default | Meaning |
| --- | --- | --- |
| `HOST`, `PORT` | `127.0.0.1`, `5000` | Where the server listens |
| `SCAN_SCOPE` | `private` | `private` allows RFC 1918, loopback and link-local only. `any` removes the limit |
| `SCAN_ALLOWLIST` | empty | Extra networks that may always be scanned, comma separated |
| `MAX_SCAN_HOSTS` | `1024` | Largest network discovery, in addresses |
| `MAX_CONCURRENT_SCANS` | `2` | Scans that run at the same time (the rest wait in a queue) |
| `SCAN_TIMEOUT` | `1800` | Seconds before a scan is stopped |
| `NMAP_PRIVILEGED` | `false` | Set to `true` after giving nmap capabilities |
| `ALLOW_REGISTRATION` | `true` | Set to `false` so only administrators can create accounts |
| `CVE_LOOKUP`, `NVD_API_KEY` | `true`, empty | Known-CVE matching against the NVD |
| `SMTP_*`, `MAIL_FROM` | empty | Mail server for password resets. Without it, reset links go to the server log |
| `DB_ENCRYPTION_KEY` | empty | Encrypts the database with SQLCipher (`pip install sqlcipher3-binary`) |
| `SESSION_COOKIE_SECURE`, `TRUST_PROXY` | `false` | Set both to `true` behind an HTTPS reverse proxy |

The `instance/` folder holds the database, the generated secret key and saved
reports. Back it up, or delete it to start again from nothing.

## Running it for a team

`run.py` only listens on localhost. To share the app, keep it that way and put nginx
or Caddy in front with HTTPS, then set `SESSION_COOKIE_SECURE=true` and
`TRUST_PROXY=true`. Use a single gunicorn worker, because scan jobs live inside that
process:

```bash
.venv/bin/gunicorn --workers 1 --threads 8 --bind 127.0.0.1:5000 wsgi:app
```

`scripts/nasst.service` is a ready-made systemd unit.

## Command line

```bash
.venv/bin/flask --app nasst create-admin NAME EMAIL    # add an administrator
.venv/bin/flask --app nasst reset-password NAME        # if someone is locked out
.venv/bin/flask --app nasst disable-2fa NAME           # if someone lost their phone
```

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

The 44 tests cover target validation, the nmap XML parser, the vulnerability rules,
sign-in and lockout, password reset, two-factor authentication, access control
between users, exports and encrypted reports. They need neither nmap nor a network.

## Project layout

```
run.py, wsgi.py          start the server
nasst/__init__.py        application factory, security headers, error pages, CLI
nasst/config.py          settings from .env
nasst/db.py              SQLite schema and helpers
nasst/security.py        password policy, hashing, tokens, audit log
nasst/sessions.py        server-side sessions, access checks, rate limiting
nasst/auth.py            sign in, registration, password reset
nasst/twofactor.py       TOTP and backup codes
nasst/account.py         own password and sessions
nasst/admin.py           users, audit log, all scans
nasst/jobs.py            background scan queue
nasst/scans.py           scan pages, history, CSV and JSON export
nasst/reports.py, pdf.py saved PDF reports
nasst/scanner/           targets.py: input validation and scan scope
                         nmap_runner.py: runs nmap, parses XML, progress, cancel
                         discovery.py, ports.py, vuln.py, cve.py
nasst/templates, static  web interface
tests/                   pytest suite
```

## Troubleshooting

| Problem | Fix |
| --- | --- |
| "nmap is not installed" | `sudo apt install nmap`, then restart the app. |
| SYN, UDP or OS detection is greyed out | See "Scan privileges". |
| "outside the allowed scan scope" | The target is a public address. Add its network to `SCAN_ALLOWLIST`, or set `SCAN_SCOPE=any`, but only if you are authorised to scan it. |
| No MAC addresses in discovery | This needs raw-socket access, and the hosts must be on the same Ethernet or Wi-Fi segment as the scanner. |
| "The NVD service could not be reached" | The server cannot reach `services.nvd.nist.gov`. The other checks still ran. |
| Forgot the admin password | `flask --app nasst reset-password admin` |

## Author

Abdelrahman Elsayed Ahmed

The IBM Plex fonts in `nasst/static/fonts` are included under the SIL Open Font
License (`OFL-LICENSE.txt` in the same folder).
