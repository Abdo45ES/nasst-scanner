import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nasst import create_app  # noqa: E402

ADMIN_PASSWORD = "Correct-Horse-7-Battery"
USER_PASSWORD = "Violet-Kettle-42-Words"


@pytest.fixture()
def app(tmp_path, monkeypatch):
    for name in ("SECRET_KEY", "DB_ENCRYPTION_KEY", "SCAN_SCOPE", "SCAN_ALLOWLIST", "NVD_API_KEY",
                 "SMTP_HOST", "ALLOW_REGISTRATION", "NMAP_PRIVILEGED", "MAX_SCAN_HOSTS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ADMIN_PASSWORD", ADMIN_PASSWORD)
    monkeypatch.setenv("CVE_LOOKUP", "false")
    application = create_app({"INSTANCE_DIR": tmp_path, "TESTING": True})
    yield application
    application.extensions["scan_manager"].pool.shutdown(wait=True)


@pytest.fixture()
def client(app):
    return app.test_client()


def csrf_token(client, path="/auth/login"):
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, f"no CSRF token on {path}"
    return match.group(1)


def post(client, path, data=None, token_from="/auth/login", **kwargs):
    data = dict(data or {})
    data["csrf_token"] = csrf_token(client, token_from)
    return client.post(path, data=data, **kwargs)


def login(client, username="admin", password=ADMIN_PASSWORD):
    return post(client, "/auth/login", {"username": username, "password": password})


def register(client, username="analyst", email="analyst@example.com", password=USER_PASSWORD):
    return post(client, "/auth/register", {"username": username, "email": email, "password": password,
                                           "confirm_password": password})


@pytest.fixture()
def admin_client(client):
    assert login(client).status_code == 302
    return client


@pytest.fixture()
def user_client(app):
    other = app.test_client()
    assert register(other).status_code == 302
    assert login(other, "analyst", USER_PASSWORD).status_code == 302
    return other
