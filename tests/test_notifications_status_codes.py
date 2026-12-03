"""Sprint II HTTP status code tests for Notifications (Elias Ghanem).

Covers 400, 401, 403, 404, 500 and 503, plus 429 from the rate-limiting
enhancement. Every error body has the same shape
{"status": "error", "message": ...} and never exposes internal details.

Run from the repository root:
    python -m pytest tests/test_notifications_status_codes.py -v
"""

import sqlite3
from pathlib import Path

import pytest

import services.notifications.routes as routes
import shared.auth as auth
from shared.app_factory import create_app
from shared.reference_client import ReferenceUnavailable

SCHEMA = Path(__file__).resolve().parents[1] / "database" / "schema.sql"
BODY = {
    "user_id": 2, "title": "Incident assigned", "message": "INC-7 was assigned to you.",
    "notification_type": "Incident Assignment", "severity": "High",
}


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "status-code-tests-" + "n" * 40)
    monkeypatch.delenv("NOTIFICATIONS_RATE_LIMIT_CREATE", raising=False)
    monkeypatch.delenv("NOTIFICATIONS_RATE_LIMIT_SEARCH", raising=False)
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA.read_text(encoding="utf-8"))
    for name, role in (("admin", "ADMIN"), ("employee", "EMPLOYEE"), ("analyst", "ANALYST")):
        db.execute(
            "INSERT INTO users (full_name, username, email, password_hash, role) VALUES (?, ?, ?, 'x', ?)",
            (name, name, f"{name}@example.test", role),
        )
    db.commit()
    monkeypatch.setattr(auth, "get_db", lambda: db)
    monkeypatch.setattr(routes, "get_db", lambda: db)
    app = create_app("notifications", [routes.bp])
    app.config["TESTING"] = True
    yield {
        "client": app.test_client(),
        "app": app,
        "admin": {"Authorization": f"Bearer {auth.create_access_token(1)}"},
        "employee": {"Authorization": f"Bearer {auth.create_access_token(2)}"},
        "analyst": {"Authorization": f"Bearer {auth.create_access_token(3)}"},
    }
    db.close()


def assert_error(response, status, fragment=""):
    assert response.status_code == status
    body = response.get_json()
    assert body["status"] == "error"
    assert fragment in body["message"]
    assert "Traceback" not in response.get_data(as_text=True)


def test_400_invalid_severity(api):
    response = api["client"].post("/notifications", json={**BODY, "severity": "Severe"}, headers=api["admin"])
    assert_error(response, 400, "severity must be one of")


def test_400_search_without_filters(api):
    assert_error(api["client"].get("/notifications/search", headers=api["admin"]), 400, "At least one")


def test_401_without_token(api):
    assert_error(api["client"].get("/notifications/1"), 401)


def test_401_forged_service_credentials(api):
    response = api["client"].post("/notifications", json=BODY, headers={
        "Authorization": "Service not-the-real-secret", "X-Service-Name": "incidents"})
    assert_error(response, 401, "Invalid service credentials.")


def test_403_employee_cannot_create(api):
    assert_error(api["client"].post("/notifications", json=BODY, headers=api["employee"]), 403)


def test_403_employee_cannot_read_another_users_history(api):
    assert_error(api["client"].get("/notifications/user/1", headers=api["employee"]), 403, "your own")


def test_404_unknown_notification(api):
    assert_error(api["client"].get("/notifications/999", headers=api["admin"]), 404, "not found")


def test_404_unknown_user_history(api):
    assert_error(api["client"].get("/notifications/user/999", headers=api["admin"]), 404, "User not found")


@pytest.mark.parametrize("method, path, body, message", [
    ("post", "/notifications", BODY, "Unable to create notification."),
    ("get", "/notifications/user/2", None, "Unable to retrieve notifications."),
    ("get", "/notifications/search?severity=High", None, "Unable to search notifications."),
    ("get", "/notifications/1", None, "Unable to retrieve notification."),
    ("put", "/notifications/1/read", None, "Unable to update notification."),
    ("delete", "/notifications/1", None, "Unable to delete notification."),
])
def test_500_database_failure_hides_details(api, monkeypatch, method, path, body, message):
    class BrokenConnection:
        def execute(self, *_args):
            raise sqlite3.OperationalError("database disk image is malformed")

        def rollback(self):
            pass

    monkeypatch.setattr(routes, "get_db", BrokenConnection)
    response = getattr(api["client"], method)(path, json=body, headers=api["admin"])
    assert_error(response, 500, message)
    assert "malformed" not in response.get_data(as_text=True)


def test_500_unexpected_exception_is_generic(api, monkeypatch):
    def crash(_row):
        raise RuntimeError("internal detail that must not leak")

    assert api["client"].post("/notifications", json=BODY, headers=api["admin"]).status_code == 201
    monkeypatch.setattr(routes, "_notification", crash)
    api["app"].config["PROPAGATE_EXCEPTIONS"] = False
    response = api["client"].get("/notifications/1", headers=api["admin"])
    assert_error(response, 500, "internal error")
    assert "must not leak" not in response.get_data(as_text=True)


def test_503_when_users_service_is_unavailable(api, monkeypatch):
    def users_down(_user_id):
        raise ReferenceUnavailable("Reference service users is unavailable.")

    api["app"].config["REFERENCE_HTTP_IN_TESTS"] = True
    monkeypatch.setattr(routes, "lookup_user", users_down)
    response = api["client"].post("/notifications", json=BODY, headers=api["admin"])
    assert_error(response, 503, "A required service is unavailable.")


def test_429_create_limit_with_headers(api, monkeypatch):
    monkeypatch.setenv("NOTIFICATIONS_RATE_LIMIT_CREATE", "3/60")
    statuses = []
    for _ in range(3):
        response = api["client"].post("/notifications", json=BODY, headers=api["admin"])
        statuses.append(response.status_code)
        assert response.headers["X-RateLimit-Limit"] == "3"
    assert statuses == [201, 201, 201]
    assert response.headers["X-RateLimit-Remaining"] == "0"
    rejected = api["client"].post("/notifications", json=BODY, headers=api["admin"])
    assert_error(rejected, 429, "Rate limit exceeded")
    assert 1 <= int(rejected.headers["Retry-After"]) <= 60


def test_429_search_limit_is_per_user(api, monkeypatch):
    monkeypatch.setenv("NOTIFICATIONS_RATE_LIMIT_SEARCH", "2/60")
    url = "/notifications/search?severity=High"
    assert [api["client"].get(url, headers=api["admin"]).status_code for _ in range(3)] == [200, 200, 429]
    assert api["client"].get(url, headers=api["analyst"]).status_code == 200


def test_rate_limit_does_not_apply_to_other_endpoints(api, monkeypatch):
    monkeypatch.setenv("NOTIFICATIONS_RATE_LIMIT_SEARCH", "1/60")
    assert all(api["client"].get("/notifications/user/2", headers=api["admin"]).status_code == 200
               for _ in range(5))


def test_unauthenticated_requests_are_not_counted(api, monkeypatch):
    monkeypatch.setenv("NOTIFICATIONS_RATE_LIMIT_CREATE", "1/60")
    for _ in range(3):
        assert api["client"].post("/notifications", json=BODY).status_code == 401
    assert api["client"].post("/notifications", json=BODY, headers=api["admin"]).status_code == 201


def test_service_app_uses_unsorted_json():
    from services.notifications.app import app

    assert app.name == "services.notifications"
    assert app.json.sort_keys is False
