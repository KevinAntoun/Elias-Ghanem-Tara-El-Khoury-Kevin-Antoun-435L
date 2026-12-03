"""Sprint II unit tests for Notification and Alert logic (Elias Ghanem).

These tests call validation, persistence and rate-limiting functions
directly (no HTTP), using pytest.raises for every rejected input and
fixtures for a private in-memory database and a controllable clock.

Run from the repository root:
    python -m pytest tests/test_notifications_unit.py -v
"""

import sqlite3
from pathlib import Path

import pytest
from flask import Flask

import services.notifications.routes as routes
from services.notifications.rate_limit import SlidingWindowLimiter, configured_limit, parse_limit
from services.notifications.routes import insert_notification, validate_new_notification

SCHEMA = Path(__file__).resolve().parents[1] / "database" / "schema.sql"


@pytest.fixture
def valid_body():
    return {
        "user_id": 1,
        "title": "Critical vulnerability on web-01",
        "message": "CVE-2024-3094 needs review.",
        "notification_type": "Vulnerability Alert",
        "severity": "Critical",
    }


@pytest.fixture
def db():
    """In-memory database with the real schema, one active and one inactive user."""
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA.read_text(encoding="utf-8"))
    for name, status in (("active_user", "Active"), ("inactive_user", "Inactive")):
        connection.execute(
            "INSERT INTO users (full_name, username, email, password_hash, role, account_status) "
            "VALUES (?, ?, ?, 'x', 'EMPLOYEE', ?)",
            (name, name, f"{name}@example.test", status),
        )
    connection.commit()
    yield connection
    connection.close()


@pytest.fixture
def app_context():
    app = Flask("services.notifications")
    app.config["TESTING"] = True
    with app.app_context():
        yield


class FakeClock:
    """Controllable time source for the sliding window."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return FakeClock()


# Creation validation

def test_valid_body_is_normalized(valid_body):
    valid_body["title"] = "  padded title  "
    assert validate_new_notification(valid_body)["title"] == "padded title"


@pytest.mark.parametrize("field", sorted(routes.CREATE_FIELDS))
def test_every_field_is_required(valid_body, field):
    del valid_body[field]
    with pytest.raises(ValueError, match="Missing required field"):
        validate_new_notification(valid_body)


@pytest.mark.parametrize("field", ["status", "read_at", "created_at", "id"])
def test_server_managed_fields_are_rejected(valid_body, field):
    valid_body[field] = "x"
    with pytest.raises(ValueError, match="server-managed"):
        validate_new_notification(valid_body)


@pytest.mark.parametrize("value", ["Email", "security alert", "", 5])
def test_unknown_notification_type_is_rejected(valid_body, value):
    valid_body["notification_type"] = value
    with pytest.raises(ValueError, match="notification_type"):
        validate_new_notification(valid_body)


@pytest.mark.parametrize("value", ["Severe", "critical", None])
def test_unknown_severity_is_rejected(valid_body, value):
    valid_body["severity"] = value
    with pytest.raises(ValueError, match="severity"):
        validate_new_notification(valid_body)


@pytest.mark.parametrize("value", [0, -1, "1", 1.5, True])
def test_user_id_must_be_positive_integer(valid_body, value):
    valid_body["user_id"] = value
    with pytest.raises(ValueError, match="user_id"):
        validate_new_notification(valid_body)


def test_message_length_boundary(valid_body):
    valid_body["message"] = "m" * 5000
    assert len(validate_new_notification(valid_body)["message"]) == 5000
    valid_body["message"] = "m" * 5001
    with pytest.raises(ValueError, match="at most 5000"):
        validate_new_notification(valid_body)


def test_body_must_be_an_object():
    with pytest.raises(ValueError, match="JSON object"):
        validate_new_notification("not an object")


# Persistence rules

def test_insert_creates_unread_notification(db, app_context, valid_body):
    created = insert_notification(db, valid_body)
    assert created["status"] == "Unread"
    assert created["read_at"] is None
    assert list(created) == list(routes.NOTIFICATION_COLUMNS)


def test_inactive_recipient_is_rejected(db, app_context, valid_body):
    valid_body["user_id"] = 2
    with pytest.raises(ValueError, match="active user"):
        insert_notification(db, valid_body)


def test_missing_recipient_is_rejected(db, app_context, valid_body):
    valid_body["user_id"] = 99
    with pytest.raises(ValueError, match="active user"):
        insert_notification(db, valid_body)
    assert db.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 0


def test_history_query_uses_index(db):
    plan = db.execute("EXPLAIN QUERY PLAN " + routes.SELECT_SQL + " WHERE user_id = ?" + routes.NEWEST_FIRST,
                      (1,)).fetchall()
    details = " ".join(step["detail"] for step in plan)
    assert "idx_notifications_user_created" in details
    assert "TEMP B-TREE" not in details


# Rate limiting

@pytest.mark.parametrize("text, expected", [("30/60", (30, 60)), ("1/1", (1, 1)), ("500/3600", (500, 3600))])
def test_parse_limit(text, expected):
    assert parse_limit(text) == expected


@pytest.mark.parametrize("text", ["30", "30/0", "0/60", "-5/60", "a/b", "30/60/1", None])
def test_invalid_limits_are_rejected(text):
    with pytest.raises(ValueError):
        parse_limit(text)


def test_limit_defaults_and_environment_override(monkeypatch):
    monkeypatch.delenv("NOTIFICATIONS_RATE_LIMIT_CREATE", raising=False)
    assert configured_limit("CREATE") == (30, 60)
    monkeypatch.setenv("NOTIFICATIONS_RATE_LIMIT_CREATE", "5/10")
    assert configured_limit("CREATE") == (5, 10)


def test_limiter_allows_up_to_limit_then_rejects(clock):
    limiter = SlidingWindowLimiter(clock)
    results = [limiter.hit("user:1", 3, 60) for _ in range(4)]
    assert [allowed for allowed, _, _ in results] == [True, True, True, False]
    assert [remaining for _, remaining, _ in results] == [2, 1, 0, 0]
    assert results[-1][2] == 60


def test_limiter_window_slides(clock):
    limiter = SlidingWindowLimiter(clock)
    limiter.hit("user:1", 2, 60)
    clock.now += 30
    limiter.hit("user:1", 2, 60)
    assert limiter.hit("user:1", 2, 60)[0] is False
    clock.now += 30.001  # the first request has left the window
    assert limiter.hit("user:1", 2, 60) == (True, 0, 0)


def test_limiter_keys_are_independent(clock):
    limiter = SlidingWindowLimiter(clock)
    assert limiter.hit("user:1", 1, 60)[0] is True
    assert limiter.hit("user:1", 1, 60)[0] is False
    assert limiter.hit("user:2", 1, 60)[0] is True
    assert limiter.hit("service:incidents", 1, 60)[0] is True
