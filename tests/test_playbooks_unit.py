"""Sprint II unit tests for Playbook and Response logic (Elias Ghanem).

These tests call validation and business-rule functions directly (no
HTTP), using pytest.raises for every rejected input and fixtures for a
private in-memory database with a seeded playbook.

Run from the repository root:
    python -m pytest tests/test_playbooks_unit.py -v
"""

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from flask import Flask

import services.playbooks.routes as routes
from services.playbooks.routes import (
    NotFound,
    PlaybookConflict,
    apply_status_rules,
    insert_action,
    insert_playbook,
    validate_new_action,
    validate_new_playbook,
    validate_status_update,
)

SCHEMA = Path(__file__).resolve().parents[1] / "database" / "schema.sql"
ADMIN, ANALYST, EMPLOYEE, INACTIVE = 1, 2, 3, 4


@pytest.fixture
def valid_playbook():
    return {
        "name": "Ransomware Containment",
        "description": "Contain and eradicate ransomware.",
        "incident_category": "Malware",
        "severity": "Critical",
        "actions": [
            {"description": "Eradicate", "step_number": 2},
            {"description": "Isolate hosts", "step_number": 1, "assigned_user_id": ANALYST},
        ],
    }


@pytest.fixture
def db():
    """In-memory database with the real schema and users of each kind."""
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA.read_text(encoding="utf-8"))
    for name, role, status in (("admin", "ADMIN", "Active"), ("analyst", "ANALYST", "Active"),
                               ("employee", "EMPLOYEE", "Active"), ("former", "ANALYST", "Inactive")):
        connection.execute(
            "INSERT INTO users (full_name, username, email, password_hash, role, account_status) "
            "VALUES (?, ?, ?, 'x', ?, ?)",
            (name, name, f"{name}@example.test", role, status),
        )
    connection.commit()
    yield connection
    connection.close()


@pytest.fixture
def app_context():
    app = Flask("services.playbooks")
    app.config["TESTING"] = True
    with app.app_context():
        yield


@pytest.fixture
def playbook(db, app_context, valid_playbook):
    """A stored playbook with Pending steps 1 and 2."""
    return insert_playbook(db, valid_playbook, ADMIN)


def action_row(db, playbook, step):
    action_id = next(a["id"] for a in playbook["actions"] if a["step_number"] == step)
    return db.execute(routes.ACTION_SELECT_SQL + " WHERE r.id = ?", (action_id,)).fetchone()


# Playbook and action validation

def test_actions_are_sorted_by_step(valid_playbook):
    _playbook, actions = validate_new_playbook(valid_playbook)
    assert [a["step_number"] for a in actions] == [1, 2]
    assert actions[1]["assigned_user_id"] is None


@pytest.mark.parametrize("field", sorted(routes.PLAYBOOK_FIELDS))
def test_playbook_fields_are_required(valid_playbook, field):
    del valid_playbook[field]
    with pytest.raises(ValueError, match="Missing required field"):
        validate_new_playbook(valid_playbook)


@pytest.mark.parametrize("field", ["created_by", "created_at", "id"])
def test_server_managed_playbook_fields_are_rejected(valid_playbook, field):
    valid_playbook[field] = 1
    with pytest.raises(ValueError, match="server-managed"):
        validate_new_playbook(valid_playbook)


def test_duplicate_step_numbers_are_rejected(valid_playbook):
    valid_playbook["actions"][1]["step_number"] = 2
    with pytest.raises(ValueError, match="distinct step_number"):
        validate_new_playbook(valid_playbook)


def test_actions_must_be_a_list(valid_playbook):
    valid_playbook["actions"] = {"description": "x", "step_number": 1}
    with pytest.raises(ValueError, match="must be a list"):
        validate_new_playbook(valid_playbook)


@pytest.mark.parametrize("step", [0, -1, "1", 1.0, True, None])
def test_step_number_must_be_positive_integer(step):
    with pytest.raises(ValueError, match="step_number"):
        validate_new_action({"description": "Isolate", "step_number": step})


def test_action_status_cannot_be_supplied():
    with pytest.raises(ValueError, match="server-managed"):
        validate_new_action({"description": "Isolate", "step_number": 1, "status": "Completed"})


def test_name_length_boundary(valid_playbook):
    valid_playbook["name"] = "n" * 150
    assert validate_new_playbook(valid_playbook)[0]["name"] == "n" * 150
    valid_playbook["name"] = "n" * 151
    with pytest.raises(ValueError, match="at most 150"):
        validate_new_playbook(valid_playbook)


@pytest.mark.parametrize("severity", ["Severe", "critical", "", 3])
def test_invalid_severity_is_rejected(valid_playbook, severity):
    valid_playbook["severity"] = severity
    with pytest.raises(ValueError, match="severity"):
        validate_new_playbook(valid_playbook)


# Status update validation

def test_empty_status_update_is_rejected():
    with pytest.raises(ValueError, match="At least one"):
        validate_status_update({})


def test_unknown_status_value_is_rejected():
    with pytest.raises(ValueError, match="status must be one of"):
        validate_status_update({"status": "Done"})


def test_future_completion_date_is_rejected():
    tomorrow = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    with pytest.raises(ValueError, match="future"):
        validate_status_update({"completion_date": tomorrow})


# Persistence and business rules (fixture database)

def test_insert_playbook_stores_pending_actions(playbook):
    assert playbook["action_count"] == 2
    assert playbook["completed_count"] == 0
    assert [a["status"] for a in playbook["actions"]] == ["Pending", "Pending"]
    assert playbook["actions"][0]["assigned_user"]["username"] == "analyst"


def test_duplicate_name_ignores_case(db, app_context, playbook, valid_playbook):
    valid_playbook["name"] = "RANSOMWARE containment"
    with pytest.raises(PlaybookConflict, match="already exists"):
        insert_playbook(db, valid_playbook, ADMIN)


@pytest.mark.parametrize("assignee, message", [
    (EMPLOYEE, "active ADMIN or ANALYST"), (INACTIVE, "active ADMIN or ANALYST"), (99, "existing user"),
])
def test_invalid_assignees_are_rejected(db, app_context, playbook, assignee, message):
    with pytest.raises(ValueError, match=message):
        insert_action(db, playbook["id"], {"description": "Recover", "step_number": 3,
                                           "assigned_user_id": assignee})


def test_add_action_to_missing_playbook(db, app_context):
    with pytest.raises(NotFound):
        insert_action(db, 999, {"description": "Recover", "step_number": 1})


def test_duplicate_step_in_playbook_conflicts(db, app_context, playbook):
    with pytest.raises(PlaybookConflict, match="Step 1 already exists"):
        insert_action(db, playbook["id"], {"description": "Again", "step_number": 1})


def test_step_cannot_start_before_earlier_steps_complete(db, playbook):
    with pytest.raises(PlaybookConflict, match="Earlier step"):
        apply_status_rules(db, action_row(db, playbook, 2), {"status": "In Progress"})


def test_status_cannot_skip_a_stage(db, playbook):
    with pytest.raises(PlaybookConflict, match="Invalid status transition"):
        apply_status_rules(db, action_row(db, playbook, 1), {"status": "Completed"})


def test_completing_records_completion_date(db, playbook):
    db.execute("UPDATE response_actions SET status = 'In Progress' WHERE playbook_id = ? AND step_number = 1",
               (playbook["id"],))
    updates = apply_status_rules(db, action_row(db, playbook, 1), {"status": "Completed"})
    assert updates["status"] == "Completed"
    assert updates["completion_date"].endswith("Z")


def test_completed_action_is_read_only(db, playbook):
    db.execute("UPDATE response_actions SET status = 'Completed' WHERE playbook_id = ? AND step_number = 1",
               (playbook["id"],))
    with pytest.raises(PlaybookConflict, match="read-only"):
        apply_status_rules(db, action_row(db, playbook, 1), {"assigned_user_id": None})


def test_completion_date_requires_completed_status(db, playbook):
    changes = validate_status_update({"completion_date": "2026-01-01"})
    with pytest.raises(PlaybookConflict, match="only be set when the action is Completed"):
        apply_status_rules(db, action_row(db, playbook, 1), changes)


def test_list_counts_match_per_playbook_counts(db, playbook):
    db.execute("UPDATE response_actions SET status = 'Completed' WHERE playbook_id = ? AND step_number = 1",
               (playbook["id"],))
    listed = db.execute(routes.PLAYBOOK_LIST_SQL + " WHERE p.id = ?", (playbook["id"],)).fetchone()
    single = db.execute(routes.PLAYBOOK_SELECT_SQL + " WHERE p.id = ?", (playbook["id"],)).fetchone()
    assert routes._playbook(listed) == routes._playbook(single)
    assert routes._playbook(listed)["completed_count"] == 1


def test_playbook_without_actions_lists_zero_counts(db, app_context, valid_playbook):
    valid_playbook["actions"] = []
    created = insert_playbook(db, valid_playbook, ADMIN)
    listed = db.execute(routes.PLAYBOOK_LIST_SQL + " WHERE p.id = ?", (created["id"],)).fetchone()
    assert (listed["action_count"], listed["completed_count"]) == (0, 0)


def test_duplicate_name_check_uses_index(db):
    plan = db.execute("EXPLAIN QUERY PLAN SELECT 1 FROM playbooks WHERE lower(name) = lower(?)",
                      ("x",)).fetchall()
    assert any("idx_playbooks_name_lower" in step["detail"] for step in plan)
