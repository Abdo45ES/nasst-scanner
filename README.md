# NASST Scanner

A web-based network security scanner: discover the devices on a network, scan
their ports, check services for weaknesses and known CVEs, and keep the results
in password-protected PDF reports.

Built with Flask, SQLite and nmap. Developed and tested on Linux (Python 3.13, nmap 7.94).
It is written to run on Windows as well (see "Windows" below), but the Windows path has
not been run on a real machine yet, so test it there before a demo.

![Dashboard](docs/dashboard.png)

![Vulnerability scan results](docs/vulnerability-scan.png)

> Scan only systems you own or have written permission to test. By default the
> app refuses any target outside private, loopback and link-local ranges.

## Quick start (Linux)

```bash
./scripts/install.sh          # installs nmap, creates .venv, installs Python packages
.venv/bin/python run.py       # starts the server on http://127.0.0.1:5000
```

Sign in as `admin`. The one-time password is in
`instance/initial_admin_password.txt`; you are asked to replace it at first
sign-in. Delete the file afterwards. To choose the first password yourself, set
`ADMIN_PASSWORD` in `.env` before the first start.

Manual setup, if you prefer:

```bash
sudo apt install nmap python3-venv
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
.venv/bin/python run.py
```

`python run.py --dev` starts Flask's development server with auto-reload instead.

After the first setup, `./scripts/run_linux.sh` starts the app (`sudo ./scripts/run_linux.sh`
for full scan features).

## Windows

1. Install Python 3.10+ from python.org (tick "Add python.exe to PATH") and nmap
   from nmap.org/download (keep Npcap ticked).
2. Double-click `scripts\run_windows.bat`. The first run creates `.venv` and
   installs the packages; after that it just starts the server.
3. Open http://127.0.0.1:5000 and sign in as `admin` with the password from
   `instance\initial_admin_password.txt`.

Run the script as Administrator to unlock SYN and UDP scans and OS detection;
without it the app uses TCP connect scans.

## Scan privileges

nmap needs raw sockets for SYN scans, UDP scans, OS detection, and for MAC
addresses and vendors in network discovery. Without them the app still works
and falls back to TCP connect scans. Three ways to get full features:

| Option | How | Notes |
| --- | --- | --- |
| Capabilities (recommended) | `./scripts/install.sh --setcap` | Grants nmap `cap_net_raw,cap_net_admin` and sets `NMAP_PRIVILEGED=true`. The web app stays unprivileged. |
| systemd | `scripts/nasst.service` | Uses `AmbientCapabilities`; set `NMAP_PRIVILEGED=true` in `.env`. |
| Root | `sudo .venv/bin/python run.py` | Simplest, but the whole web app then runs as root. Fine for a lab, not for a server. |

The dashboard shows which mode is active under "This server".

## What it does

- **Network discovery** - ping/ARP sweep of a range; the detailed mode also
  checks the 100 most common ports and guesses the OS to classify each device.
- **Port scan** - TCP connect, SYN or UDP; service and version detection;
  optional OS detection.
- **Vulnerability scan** - every finding is tied to evidence:
  - *Confirmed*: TLS/SSL versions and weak ciphers, expired / self-signed / weak
    certificates, broken SSH algorithms, anonymous FTP, SMBv1, SMB signing,
    missing HTTP security headers, cookie flags, version disclosure.
  - *Reachable service*: Telnet, FTP, databases, RDP, VNC, Docker API and
    other services that should not be exposed.
  - *Version match*: CVEs that the NVD records for the detected product
    version (needs internet access; an `NVD_API_KEY` makes it faster).
  The checks observe and report. They never exploit anything or try passwords.
- **Reports** - PDF per scan, optionally encrypted with AES-256; CSV and JSON export.
- **Accounts** - registration, password policy, two-factor authentication
  (TOTP) with backup codes, session list, password reset by e-mail.
- **Administration** - users, audit log, all scans, effective settings.

Scans run in the background with live progress and can be cancelled. Results
are stored per user in the database.

## Configuration

Everything is set in `.env` (see `.env.example`); restart after changing it.

| Setting | Default | Meaning |
| --- | --- | --- |
| `HOST`, `PORT` | `127.0.0.1`, `5000` | Where the server listens |
| `SCAN_SCOPE` | `private` | `private` = RFC 1918, loopback, link-local only. `any` lifts the limit |
| `SCAN_ALLOWLIST` | empty | Extra networks that may always be scanned, comma separated |
| `MAX_SCAN_HOSTS` | `1024` | Largest network discovery, in addresses |
| `MAX_CONCURRENT_SCANS` | `2` | Scans running at once (others queue) |
| `SCAN_TIMEOUT` | `1800` | Seconds before a scan is stopped |
| `NMAP_PRIVILEGED` | `false` | Set `true` after granting nmap capabilities |
| `ALLOW_REGISTRATION` | `true` | Set `false` so only administrators create accounts |
| `CVE_LOOKUP`, `NVD_API_KEY` | `true`, empty | Known-CVE matching against the NVD |
| `SMTP_*`, `MAIL_FROM` | empty | Outgoing mail for password resets. Without it, reset links go to the server log |
| `DB_ENCRYPTION_KEY` | empty | Encrypts the database with SQLCipher (`pip install sqlcipher3-binary`) |
| `SESSION_COOKIE_SECURE`, `TRUST_PROXY` | `false` | Set both `true` behind an HTTPS reverse proxy |

Data lives in `instance/`: the database, the generated secret key and saved
reports. Back that directory up; delete it to start from scratch.

## Running it for other people

`run.py` binds to localhost. To serve a team, keep it there and put nginx or
Caddy in front with HTTPS, then set `SESSION_COOKIE_SECURE=true` and
`TRUST_PROXY=true`. Use one gunicorn worker (scan jobs live in that process):

```bash
.venv/bin/gunicorn --workers 1 --threads 8 --bind 127.0.0.1:5000 wsgi:app
```

`scripts/nasst.service` is a ready systemd unit.

## Command line

```bash
.venv/bin/flask --app nasst create-admin NAME EMAIL    # add an administrator
.venv/bin/flask --app nasst reset-password NAME        # locked out
.venv/bin/flask --app nasst disable-2fa NAME           # lost phone
```

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

The suite covers target validation, the nmap parser, the vulnerability rules,
sign-in, lockout, password reset, two-factor, access control between users,
exports and encrypted reports. It does not need nmap or a network.

## Layout

```
run.py, wsgi.py          start the server
nasst/__init__.py        application factory, security headers, error pages, CLI
nasst/config.py          settings from .env
nasst/db.py              SQLite schema and helpers
nasst/security.py        password policy, hashing, tokens, secret encryption, audit log
nasst/sessions.py        server-side sessions, access decorators, rate limiting
nasst/auth.py            sign in / register / password reset
nasst/twofactor.py       TOTP and backup codes
nasst/account.py         own password and sessions
nasst/admin.py           users, audit log, all scans
nasst/jobs.py            background scan queue
nasst/scans.py           scan pages, history, CSV / JSON export
nasst/reports.py, pdf.py saved PDF reports
nasst/scanner/           targets.py  validation and scope policy
                         nmap_runner.py  runs nmap, parses XML, progress, cancel
                         discovery.py, ports.py, vuln.py, cve.py
nasst/templates, static  interface (no CDN: fonts and icons are bundled)
tests/                   pytest suite
```

## Troubleshooting

- **"nmap is not installed"** - `sudo apt install nmap`, then restart.
- **SYN / UDP / OS detection greyed out** - see "Scan privileges".
- **"outside the allowed scan scope"** - the target is a public address. Add its
  network to `SCAN_ALLOWLIST`, or set `SCAN_SCOPE=any`, only if you are authorised.
- **No MAC addresses in discovery** - needs privileges, and the hosts must be on
  the same Ethernet/Wi-Fi segment as the scanner.
- **"The NVD service could not be reached"** - the server has no route to
  `services.nvd.nist.gov`. All other checks still ran.
- **Forgot the admin password** - `flask --app nasst reset-password admin`.

IBM Plex fonts are bundled under the SIL Open Font License
(`nasst/static/fonts/OFL-LICENSE.txt`).
