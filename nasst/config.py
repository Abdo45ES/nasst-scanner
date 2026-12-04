"""Configuration: everything comes from environment variables / the .env file."""
from __future__ import annotations

import ipaddress
import os
import secrets
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
VERSION = "2.0.0"


def _bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.getenv(name, "") or default)
    except ValueError:
        value = default
    return max(low, min(high, value))


def _secret_key(instance: Path) -> str:
    """Use SECRET_KEY from the environment, otherwise keep one in instance/."""
    key = (os.getenv("SECRET_KEY") or "").strip()
    if key:
        return key
    key_file = instance / "secret_key"
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip()
    key = secrets.token_hex(32)
    key_file.write_text(key, encoding="utf-8")
    try:
        key_file.chmod(0o600)
    except OSError:
        pass
    return key


def _allowlist(raw: str) -> list:
    networks = []
    for item in raw.replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise RuntimeError(f"SCAN_ALLOWLIST contains an invalid network: {item!r}")
    return networks


def load_config(overrides: dict | None = None) -> dict:
    load_dotenv(BASE_DIR / ".env")
    overrides = overrides or {}

    instance = Path(overrides.get("INSTANCE_DIR") or os.getenv("NASST_INSTANCE") or BASE_DIR / "instance")
    instance.mkdir(parents=True, exist_ok=True)
    try:
        instance.chmod(0o700)
    except OSError:
        pass
    reports_dir = instance / "reports"
    reports_dir.mkdir(exist_ok=True)

    scope = (os.getenv("SCAN_SCOPE") or "private").strip().lower()
    if scope not in {"private", "any"}:
        scope = "private"

    config = {
        "VERSION": VERSION,
        "INSTANCE_DIR": instance,
        "REPORTS_DIR": reports_dir,
        "DATABASE": instance / "nasst.db",
        "DB_ENCRYPTION_KEY": (os.getenv("DB_ENCRYPTION_KEY") or "").strip(),
        "SECRET_KEY": _secret_key(instance),
        # Cookies / sessions
        "SESSION_COOKIE_NAME": "nasst_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": _bool("SESSION_COOKIE_SECURE"),
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=12),
        "SESSION_HOURS": 12,
        "SESSION_IDLE_MINUTES": _int("SESSION_IDLE_MINUTES", 60, 5, 720),
        "TRUST_PROXY": _bool("TRUST_PROXY"),
        "MAX_CONTENT_LENGTH": 256 * 1024,
        "WTF_CSRF_TIME_LIMIT": None,
        # Accounts
        "ALLOW_REGISTRATION": _bool("ALLOW_REGISTRATION", True),
        "ADMIN_USERNAME": (os.getenv("ADMIN_USERNAME") or "admin").strip(),
        "ADMIN_EMAIL": (os.getenv("ADMIN_EMAIL") or "admin@nasst.local").strip(),
        "ADMIN_PASSWORD": os.getenv("ADMIN_PASSWORD") or "",
        "LOGIN_MAX_FAILURES": 5,
        "LOGIN_WINDOW_MINUTES": 15,
        # Scanning
        "SCAN_SCOPE": scope,
        "SCAN_ALLOWLIST": _allowlist(os.getenv("SCAN_ALLOWLIST") or ""),
        "MAX_SCAN_HOSTS": _int("MAX_SCAN_HOSTS", 1024, 1, 65536),
        "MAX_CONCURRENT_SCANS": _int("MAX_CONCURRENT_SCANS", 2, 1, 8),
        "MAX_ACTIVE_SCANS_PER_USER": 2,
        "SCAN_TIMEOUT": _int("SCAN_TIMEOUT", 1800, 60, 21600),
        "NMAP_PATH": (os.getenv("NMAP_PATH") or "").strip(),
        "NMAP_PRIVILEGED": _bool("NMAP_PRIVILEGED"),
        # Vulnerability intelligence
        "CVE_LOOKUP": _bool("CVE_LOOKUP", True),
        "NVD_API_KEY": (os.getenv("NVD_API_KEY") or "").strip(),
        # Mail
        "SMTP_HOST": (os.getenv("SMTP_HOST") or "").strip(),
        "SMTP_PORT": _int("SMTP_PORT", 587, 1, 65535),
        "SMTP_USER": (os.getenv("SMTP_USER") or "").strip(),
        "SMTP_PASSWORD": os.getenv("SMTP_PASSWORD") or "",
        "MAIL_FROM": (os.getenv("MAIL_FROM") or os.getenv("SMTP_USER") or "").strip(),
        "TESTING": False,
    }
    config.update(overrides)
    return config
