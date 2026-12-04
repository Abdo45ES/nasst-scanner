"""Password policy, hashing, tokens, encryption of secrets, audit log, client IP."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import current_app, g, request
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db, now_str

HASH_METHOD = "scrypt"
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})+$")

COMMON_PASSWORDS = {
    "password1234", "123456789012", "qwertyuiop12", "admin@123456", "password@123",
    "welcome@1234", "letmein@1234", "changeme@123", "p@ssw0rd1234", "administrator1",
}

# A real hash to compare against when the username does not exist, so that
# login takes the same time whether or not the account is there.
_DUMMY_HASH = generate_password_hash("nasst-dummy-password", method=HASH_METHOD)


def validate_username(username: str) -> str | None:
    if not USERNAME_RE.match(username or ""):
        return "Username must be 3-32 characters: letters, numbers, dot, dash or underscore."
    return None


def validate_email(email: str) -> str | None:
    if not email or len(email) > 254 or not EMAIL_RE.match(email):
        return "Enter a valid email address."
    return None


def validate_password(password: str, username: str = "", email: str = "") -> str | None:
    """Return an error message, or None when the password is acceptable."""
    if len(password) < 12:
        return "Password must be at least 12 characters long."
    if len(password) > 128:
        return "Password must be at most 128 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must include an uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include a lowercase letter."
    if not re.search(r"\d", password):
        return "Password must include a number."
    if not re.search(r"[^A-Za-z0-9]", password):
        return "Password must include a symbol."
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return "That password is too common. Choose a different one."
    if username and len(username) >= 3 and username.lower() in lowered:
        return "Password must not contain your username."
    local = email.split("@")[0].lower() if email else ""
    if len(local) >= 4 and local in lowered:
        return "Password must not contain your email name."
    return None


def hash_password(password: str) -> str:
    return generate_password_hash(password, method=HASH_METHOD)


def verify_password(stored_hash: str | None, password: str) -> bool:
    if not stored_hash:
        check_password_hash(_DUMMY_HASH, password)
        return False
    try:
        return check_password_hash(stored_hash, password)
    except (ValueError, TypeError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    return not stored_hash.startswith(HASH_METHOD + ":")


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def keyed_hash(value: str) -> str:
    """HMAC with the application secret - used for backup codes."""
    key = current_app.config["SECRET_KEY"].encode("utf-8")
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def _fernet() -> Fernet:
    cached = current_app.extensions.get("nasst_fernet")
    if cached is None:
        derived = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=b"nasst-secret-box", info=b"totp-secrets"
        ).derive(current_app.config["SECRET_KEY"].encode("utf-8"))
        cached = Fernet(base64.urlsafe_b64encode(derived))
        current_app.extensions["nasst_fernet"] = cached
    return cached


def encrypt_secret(value: str) -> str:
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_secret(value: str) -> str | None:
    try:
        return _fernet().decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def client_ip() -> str:
    return (request.remote_addr or "unknown")[:64]


def is_safe_next(target: str | None) -> bool:
    """Only allow redirects to a path on this site."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return False
    parts = urlsplit(target)
    return not parts.netloc and not parts.scheme


def audit(action: str, detail: str = "", user=None, username: str | None = None, commit: bool = True) -> None:
    """Write an entry to the audit log."""
    user = user if user is not None else g.get("user")
    user_id = user["id"] if user is not None else None
    name = username or (user["username"] if user is not None else None)
    try:
        ip = client_ip()
    except RuntimeError:
        ip = None
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (created_at, user_id, username, action, detail, ip) VALUES (?, ?, ?, ?, ?, ?)",
        (now_str(), user_id, name, action, detail[:500], ip),
    )
    if commit:
        db.commit()
