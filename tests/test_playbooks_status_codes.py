"""Sprint II HTTP status code and readiness tests for Playbooks (Elias Ghanem).

Covers 400, 401, 403, 404, 500 and 503, plus the /ready readiness endpoint
from the Health and Readiness Checks enhancement. Every error body has the
same shape {"status": "error", "message": ...} and never exposes internals.

Run from the repository root:
    python -m pytest tests/test_playbooks_status_codes.py -v
"""

import sqlite3
from pathlib import Path

import pytest
import requests

import services.playbooks.health as health
import services.playbooks.routes as routes
import shared.auth as auth
from shared.app_factory import create_app
from shared.reference_client import ReferenceUnavailable

SCHEMA = Path(__file__).resolve().parents[1] / "database" / "schema.sql"
BODY = {"name": "Phishing Response", "description": "Respond to phishing.",
        "incident_category": "Phishing", "severity": "High"}


class FakeResponse:
    def __init__(self, status_code):
        self.status_code = status_code


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "status-code-tests-" + "p" * 40)
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA.read_text(encoding="utf-8"))
    for name, role in (("admin", "ADMIN"), ("analyst", "ANALYST"), ("auditor", "AUDITOR"), ("employee", "EMPLOYEE")):
        db.execute(
            "INSERT INTO users (full_name, username, email, password_hash, role) VALUES (?, ?, ?, 'x', ?)",
            (name, name, f"{name}@example.test", role),
        )
    db.commit()
    monkeypatch.setattr(auth, "get_db", lambda: db)
    monkeypatch.setattr(routes, "get_db", lambda: db)
    monkeypatch.setattr(health, "get_db", lambda: db)
    monkeypatch.setattr(health.requests, "get", lambda *_args, **_kwargs: FakeResponse(200))
    app = create_app("playbooks", [routes.bp, routes.actions_bp, health.health_bp])
    app.config["TESTING"] = True
    yield {
        "client": app.test_client(),
        "app": app,
        "db": db,
        "admin": {"Authorization": f"Bearer {auth.create_access_token(1)}"},
        "auditor": {"Authorization": f"Bearer {auth.create_access_token(3)}"},
        "employee": {"Authorization": f"Bearer {auth.create_access_token(4)}"},
    }
    db.close()


def assert_error(response, status, fragment=""):
    assert response.status_code == status
    body = response.get_json()
    assert body["status"] == "error"
    assert fragment in body["message"]
    assert "Traceback" not in response.get_data(as_text=True)


def test_400_missing_fields(api):
    response = api["client"].post("/playbooks", json={"name": "Only a name"}, headers=api["admin"])
    assert_error(response, 400, "Missing required field")


def test_400_wrong_content_type(api):
    response = api["client"].post("/playbooks", data="name=x", headers=api["admin"])
    assert_error(response, 400, "Content-Type must be application/json.")


def test_401_without_token(api):
    assert_error(api["client"].get("/playbooks"), 401)


def test_401_expired_or_forged_token(api):
    assert_error(api["client"].get("/playbooks", headers={"Authorization": "Bearer abc.def.ghi"}), 401)


def test_403_auditor_cannot_create(api):
    assert_error(api["client"].post("/playbooks", json=BODY, headers=api["auditor"]), 403)


def test_403_employee_has_no_access(api):
    assert_error(api["client"].get("/playbooks", headers=api["employee"]), 403)


def test_404_unknown_playbook(api):
    assert_error(api["client"].get("/playbooks/999", headers=api["admin"]), 404, "Playbook not found.")


def test_404_unknown_action(api):
    response = api["client"].put("/actions/999/status", json={"status": "In Progress"}, headers=api["admin"])
    assert_error(response, 404, "Response action not found.")


@pytest.mark.parametrize("method, path, body, message", [
    ("post", "/playbooks", BODY, "Unable to create playbook."),
    ("get", "/playbooks", None, "Unable to retrieve playbooks."),
    ("get", "/playbooks/1", None, "Unable to retrieve playbook."),
    ("post", "/playbooks/1/actions", {"description": "Isolate", "step_number": 1}, "Unable to add response action."),
    ("put", "/actions/1/status", {"status": "In Progress"}, "Unable to update response action."),
    ("delete", "/playbooks/1", None, "Unable to delete playbook."),
])
def test_500_database_failure_hides_details(api, monkeypatch, method, path, body, message):
    class BrokenConnection:
        in_transaction = False

        def execute(self, *_args):
            raise sqlite3.OperationalError("database disk image is malformed")

        def commit(self):
            pass

        def rollback(self):
            pass

    monkeypatch.setattr(routes, "get_db", BrokenConnection)
    response = getattr(api["client"], method)(path, json=body, headers=api["admin"])
    assert_error(response, 500, message)
    assert "malformed" not in response.get_data(as_text=True)


def test_500_unexpected_exception_is_generic(api, monkeypatch):
    def crash(_row):
        raise RuntimeError("internal detail that must not leak")

    assert api["client"].post("/playbooks", json=BODY, headers=api["admin"]).status_code == 201
    monkeypatch.setattr(routes, "_playbook", crash)
    api["app"].config["PROPAGATE_EXCEPTIONS"] = False
    response = api["client"].get("/playbooks", headers=api["admin"])
    assert_error(response, 500, "internal error")
    assert "must not leak" not in response.get_data(as_text=True)


def test_503_when_users_service_is_unavailable(api, monkeypatch):
    def users_down(_user_id):
        raise ReferenceUnavailable("Reference service users is unavailable.")

    api["app"].config["REFERENCE_HTTP_IN_TESTS"] = True
    monkeypatch.setattr(routes, "lookup_user", users_down)
    body = {**BODY, "actions": [{"description": "Isolate", "step_number": 1, "assigned_user_id": 2}]}
    response = api["client"].post("/playbooks", json=body, headers=api["admin"])
    assert_error(response, 503, "A required service is unavailable.")
    assert api["db"].execute("SELECT COUNT(*) FROM playbooks").fetchone()[0] == 0


# Health and readiness enhancement

def test_health_is_liveness_only(api):
    response = api["client"].get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "service": "playbooks"}


def test_ready_when_all_dependencies_are_up(api):
    response = api["client"].get("/ready")
    body = response.get_json()
    assert response.status_code == 200
    assert body["status"] == "ready"
    assert {name: check["status"] for name, check in body["checks"].items()} == {
        "database": "up", "users_service": "up"}
    assert all(check["duration_ms"] >= 0 for check in body["checks"].values())


def test_not_ready_when_users_service_is_unreachable(api, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise requests.ConnectionError("Connection refused to http://users:5001")

    monkeypatch.setattr(health.requests, "get", refuse)
    response = api["client"].get("/ready")
    body = response.get_json()
    assert response.status_code == 503
    assert body["status"] == "not ready"
    assert body["checks"]["users_service"] == {**body["checks"]["users_service"],
                                               "status": "down", "detail": "Users service is unreachable"}
    assert body["checks"]["database"]["status"] == "up"
    assert "5001" not in response.get_data(as_text=True)


def test_not_ready_when_users_service_times_out(api, monkeypatch):
    def slow(*_args, **_kwargs):
        raise requests.Timeout()

    monkeypatch.setattr(health.requests, "get", slow)
    body = api["client"].get("/ready").get_json()
    assert body["checks"]["users_service"]["detail"] == "Users service did not answer within 2 seconds"


def test_not_ready_when_users_service_is_unhealthy(api, monkeypatch):
    monkeypatch.setattr(health.requests, "get", lambda *_args, **_kwargs: FakeResponse(500))
    body = api["client"].get("/ready").get_json()
    assert body["checks"]["users_service"]["detail"] == "Users service returned HTTP 500"


def test_not_ready_when_database_is_broken(api):
    api["db"].execute("DROP TABLE response_actions")
    response = api["client"].get("/ready")
    body = response.get_json()
    assert response.status_code == 503
    assert body["checks"]["database"] == {**body["checks"]["database"],
                                          "status": "down", "detail": "database query failed"}
    assert "no such table" not in response.get_data(as_text=True)


def test_service_app_registers_readiness():
    from services.playbooks.app import app

    assert "/ready" in {rule.rule for rule in app.url_map.iter_rules()}
