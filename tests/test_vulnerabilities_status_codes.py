"""Sprint II HTTP status code tests for Vulnerability Management (Elias Ghanem).

One test per required status code: 400, 401, 403, 404, 500 and 503. Every
error body has the same shape {"status": "error", "message": ...} and never
contains tracebacks, SQL or file paths.

Run from the repository root:
    python -m pytest tests/test_vulnerabilities_status_codes.py -v
"""

import sqlite3
from pathlib import Path

import pytest

import services.vulnerabilities.routes as routes
import shared.auth as auth
from shared.app_factory import create_app
from shared.reference_client import ReferenceUnavailable

SCHEMA = Path(__file__).resolve().parents[1] / "database" / "schema.sql"
BODY = {
    "title": "XZ Utils backdoor", "description": "Backdoor in liblzma.",
    "cve_identifier": "CVE-2024-3094", "cvss_score": 10.0, "severity": "Critical",
    "affected_asset_id": 1, "discovery_source": "Vulnerability Scan",
}


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "status-code-tests-" + "s" * 40)
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA.read_text(encoding="utf-8"))
    for name, role in (("admin", "ADMIN"), ("employee", "EMPLOYEE")):
        db.execute(
            "INSERT INTO users (full_name, username, email, password_hash, role) VALUES (?, ?, ?, 'x', ?)",
            (name, name, f"{name}@example.test", role),
        )
    db.execute("INSERT INTO assets (name, asset_type, owner_id, criticality) VALUES ('web-01', 'Server', 1, 'High')")
    db.commit()
    monkeypatch.setattr(auth, "get_db", lambda: db)
    monkeypatch.setattr(routes, "get_db", lambda: db)
    app = create_app("vulnerabilities", [routes.bp])
    app.config["TESTING"] = True
    yield {
        "client": app.test_client(),
        "app": app,
        "admin": {"Authorization": f"Bearer {auth.create_access_token(1)}"},
        "employee": {"Authorization": f"Bearer {auth.create_access_token(2)}"},
    }
    db.close()


def assert_error(response, status, fragment):
    assert response.status_code == status
    body = response.get_json()
    assert body["status"] == "error"
    assert fragment in body["message"]
    assert "Traceback" not in response.get_data(as_text=True)


def test_400_missing_fields(api):
    response = api["client"].post("/vulnerabilities", json={"title": "only a title"}, headers=api["admin"])
    assert_error(response, 400, "Missing required field")


def test_400_malformed_json(api):
    response = api["client"].post(
        "/vulnerabilities", data="{bad json", content_type="application/json", headers=api["admin"])
    assert_error(response, 400, "valid JSON object")


def test_401_without_token(api):
    assert_error(api["client"].get("/vulnerabilities"), 401, "")


def test_401_with_invalid_token(api):
    response = api["client"].get("/vulnerabilities", headers={"Authorization": "Bearer not-a-jwt"})
    assert_error(response, 401, "")


def test_403_employee_cannot_list(api):
    assert_error(api["client"].get("/vulnerabilities", headers=api["employee"]), 403, "")


def test_404_unknown_vulnerability(api):
    assert_error(api["client"].get("/vulnerabilities/999", headers=api["admin"]), 404, "not found")


def test_404_unknown_route(api):
    assert_error(api["client"].get("/vulnerabilities/abc/extra", headers=api["admin"]), 404, "")


def test_500_database_failure_hides_details(api, monkeypatch):
    def broken_db():
        raise sqlite3.OperationalError("disk I/O error at C:/secret/path.db")

    monkeypatch.setattr(routes, "get_db", broken_db)
    response = api["client"].get("/vulnerabilities/1", headers=api["admin"])
    assert_error(response, 500, "Unable to retrieve vulnerability.")
    assert "secret" not in response.get_data(as_text=True)


def test_500_unexpected_exception_is_generic(api, monkeypatch):
    def crash(_row):
        raise RuntimeError("internal detail that must not leak")

    assert api["client"].post("/vulnerabilities", json=BODY, headers=api["admin"]).status_code == 201
    monkeypatch.setattr(routes, "_vulnerability", crash)
    # Flask re-raises in TESTING mode; disable that to see the production response.
    api["app"].config["PROPAGATE_EXCEPTIONS"] = False
    response = api["client"].get("/vulnerabilities", headers=api["admin"])
    assert_error(response, 500, "internal error")
    assert "must not leak" not in response.get_data(as_text=True)


def test_503_when_assets_service_is_unavailable(api, monkeypatch):
    def assets_down(_asset_id):
        raise ReferenceUnavailable("Reference service assets is unavailable.")

    api["app"].config["REFERENCE_HTTP_IN_TESTS"] = True
    monkeypatch.setattr(routes, "lookup_asset", assets_down)
    response = api["client"].post("/vulnerabilities", json=BODY, headers=api["admin"])
    assert_error(response, 503, "A required service is unavailable.")


@pytest.mark.parametrize("method, path, body, message", [
    ("post", "/vulnerabilities", BODY, "Unable to create vulnerability."),
    ("get", "/vulnerabilities", None, "Unable to retrieve vulnerabilities."),
    ("get", "/vulnerabilities/search?severity=High", None, "Unable to search vulnerabilities."),
    ("put", "/vulnerabilities/1", {"description": "new"}, "Unable to update vulnerability."),
    ("delete", "/vulnerabilities/1", None, "Unable to delete vulnerability."),
])
def test_500_every_route_reports_database_failure(api, monkeypatch, method, path, body, message):
    class BrokenConnection:
        def execute(self, *_args):
            raise sqlite3.OperationalError("database disk image is malformed")

        def rollback(self):
            pass

    assert api["client"].post("/vulnerabilities", json=BODY, headers=api["admin"]).status_code == 201
    monkeypatch.setattr(routes, "get_db", BrokenConnection)
    response = getattr(api["client"], method)(path, json=body, headers=api["admin"])
    assert_error(response, 500, message)
    assert "malformed" not in response.get_data(as_text=True)


def test_service_app_uses_unsorted_json():
    from services.vulnerabilities.app import app

    assert app.name == "services.vulnerabilities"
    assert app.json.sort_keys is False
