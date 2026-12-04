# What changed from the original project (version 2.0)

The original `Atta_fyp` folder could not start on a fresh Linux machine and had
security flaws that matter in a security tool. Version 2.0 is a rebuild that
keeps every feature and the NASST name.

## Why the original did not run

| Problem | Fix |
| --- | --- |
| `requirements.txt` missed `python-dotenv`, `requests`, `humanize`, `mac_vendor_lookup` and `pysqlcipher3` (which rarely builds), and listed `typing`, which breaks installs | Pinned, complete requirements; SQLCipher is optional |
| `app.py` was older than the templates: pages called `/scan-status`, `/api/chart-data`, `admin_logs` and other routes that did not exist, and `admin/logs.html`, `settings.html`, `reports.html` were missing | One consistent code base; every link has a route and a template |
| `users.db` was SQLCipher-encrypted; without the exact key and library nothing loaded | Plain SQLite in `instance/`, encryption optional through `DB_ENCRYPTION_KEY` |
| ARP discovery used scapy and failed without root (the error in `app_err2.txt`) | nmap does discovery; works unprivileged, better with privileges |
| `admin.py` called `generate_password_hash` without importing it; `_check_ftp_vulnerabilities` and two more methods were called but never written | Rewritten and covered by tests |
| Scans ran inside the web request, so the page hung and timed out | Background jobs with live progress and cancel |

## Security flaws fixed

| Flaw in the original | Now |
| --- | --- |
| Hard-coded administrator `admin` / `Admin@123456` | Random one-time password on first start, forced change |
| The zipped `.env` held a Gmail password, the `SECRET_KEY` and the database key | No secrets in the project; `.env` is git-ignored. **Revoke that Gmail app password and stop using those keys** |
| Target and ports went to nmap unchecked (`-iL /etc/passwd`, `--script ...` could be injected) | Parsed with `ipaddress`, rewritten in canonical form, argument list, no shell |
| No scope limit: any internet host could be scanned | Private ranges only unless the administrator allow-lists more |
| `/check-encryption/<file>` needed no sign-in; `/delete-report` took a file name from the browser, so `../` could delete files outside the reports folder | Reports are addressed by random id and checked against the owner |
| Report content came from the browser (`report_data`), so a report could be forged | Reports are generated on the server from the stored scan |
| Report password travelled in the URL (`?password=`) | The PDF itself is AES-256 encrypted; the password never reaches a URL or the database |
| Scan counters and "security status" were global variables shared by all users and lost on restart | Per-user results in the database |
| `app.secret_key = os.urandom(24)` signed everyone out on each restart; `debug=True` exposed the Werkzeug console | Persistent key, no debugger in the production runner |
| No CSRF protection on JSON and admin forms; sign-out by GET | CSRF tokens on every POST; sign-out is a POST |
| Lockout compared local time with UTC and counted successful sign-ins | UTC everywhere; only failures count; separate limit for 2FA codes |
| TOTP secrets and backup codes stored in clear; codes made with `random`; unlimited guesses at the 6-digit code; a code could be replayed | Secrets encrypted, codes hashed and generated with `secrets`, five wrong codes lock the step, used codes rejected |
| Password reset links never expired and accepted weak passwords | One hour, single use, stored hashed, full password policy, signs out all devices |
| Open redirect through `next=` | Only local paths accepted |
| Banner text was written into PDFs and CSVs as-is | Escaped in PDFs; spreadsheet formulas neutralised in CSV |
| Font Awesome and other assets loaded from CDNs | Everything is local; strict Content-Security-Policy with no inline script |

## Vulnerability results are now evidence-based

The original reported fixed text for an open port: port 80 always "had"
CVE-2019-9894, port 3389 always BlueKeep, whether or not the host was affected.
The Exploit-DB lookup scraped HTML that the site no longer serves.

Now a finding appears only when a check observed something, and each one shows
its evidence, how sure it is (confirmed / reachable service / version match),
and how to fix it. CVEs come from the NVD API for the exact product version
nmap detected, with CVSS scores.

## Removed

- `geo_intel.py` (sent target addresses to ip-api.com over plain HTTP; of no use
  for private networks).
- Exploit-DB scraping.
- Old accounts and reports are not migrated: the old database is encrypted with
  the key that leaked in `.env`. Create the accounts again.

## Added

Scan history with filters, re-run and delete; JSON export; account page with
active sessions; administrator overview, user management with temporary
passwords, searchable audit log; light and dark theme; mobile layout; Linux
install script and systemd unit; Windows start script (`scripts\run_windows.bat`) with
Administrator detection and nmap install-path lookup; 44 automated tests.
