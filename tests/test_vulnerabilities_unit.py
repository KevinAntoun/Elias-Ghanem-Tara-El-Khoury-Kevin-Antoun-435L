"""Sprint II unit tests for Vulnerability Management logic (Elias Ghanem).

These tests call the service's validation and business-rule functions
directly (no HTTP), using pytest.raises for every rejected input and
fixtures for a private in-memory database.

Run from the repository root:
    python -m pytest tests/test_vulnerabilities_unit.py -v
"""

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from flask import Flask

import services.vulnerabilities.routes as routes
from services.vulnerabilities.routes import (
    VulnerabilityConflict,
    apply_update_rules,
    cvss_severity,
    insert_vulnerability,
    validate_new_vulnerability,
    validate_update,
)

SCHEMA = Path(__file__).resolve().parents[1] / "database" / "schema.sql"


@pytest.fixture
def valid_body():
    """A complete, valid creation body that tests modify one field at a time."""
    return {
        "title": "OpenSSH regreSSHion",
        "description": "Signal handler race condition in sshd.",
        "cve_identifier": "cve-2024-6387",
        "cvss_score": 8.1,
        "severity": "High",
        "affected_asset_id": 1,
        "discovery_source": "Vulnerability Scan",
    }


@pytest.fixture
def db():
    """In-memory database with the real schema, one user and one asset."""
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA.read_text(encoding="utf-8"))
    connection.execute(
        "INSERT INTO users (full_name, username, email, password_hash, role) "
        "VALUES ('Unit Admin', 'unit_admin', 'unit@example.test', 'x', 'ADMIN')"
    )
    connection.execute(
        "INSERT INTO assets (name, asset_type, owner_id, criticality) "
        "VALUES ('unit-server', 'Server', 1, 'High')"
    )
    connection.commit()
    yield connection
    connection.close()


@pytest.fixture
def app_context():
    """insert_vulnerability reads current_app; use local (test) references."""
    app = Flask("services.vulnerabilities")
    app.config["TESTING"] = True
    with app.app_context():
        yield


def row(status="Open", severity="High", cvss_score=8.1, created_at="2026-01-10T08:00:00.000Z"):
    """A stored record as apply_update_rules receives it."""
    return {"status": status, "severity": severity, "cvss_score": cvss_score, "created_at": created_at}


# CVSS rating scale boundaries

@pytest.mark.parametrize("score, expected", [
    (0.1, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"),
    (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical"),
])
def test_cvss_severity_boundaries(score, expected):
    assert cvss_severity(score) == expected


# Creation validation

def test_valid_body_is_normalized(valid_body):
    result = validate_new_vulnerability(valid_body)
    assert result["cve_identifier"] == "CVE-2024-6387"
    assert result["cvss_score"] == 8.1
    assert set(result) == routes.CREATE_FIELDS


@pytest.mark.parametrize("score", [0.0, 10.1, -1, 5.55, float("nan"), float("inf"), "7.5", True, None])
def test_invalid_cvss_scores_are_rejected(valid_body, score):
    valid_body["cvss_score"] = score
    with pytest.raises(ValueError, match="cvss_score"):
        validate_new_vulnerability(valid_body)


@pytest.mark.parametrize("cve", ["CVE-24-1234", "CVE-2024-123", "2024-1234", "CVE-2024-12a4", "", 2024])
def test_invalid_cve_identifiers_are_rejected(valid_body, cve):
    valid_body["cve_identifier"] = cve
    with pytest.raises(ValueError, match="cve_identifier"):
        validate_new_vulnerability(valid_body)


def test_severity_must_match_cvss_band(valid_body):
    valid_body["severity"] = "Critical"
    with pytest.raises(ValueError, match="severity must be High"):
        validate_new_vulnerability(valid_body)


@pytest.mark.parametrize("field", sorted(routes.CREATE_FIELDS))
def test_every_field_is_required(valid_body, field):
    del valid_body[field]
    with pytest.raises(ValueError, match="Missing required field"):
        validate_new_vulnerability(valid_body)


@pytest.mark.parametrize("field", ["status", "created_at", "resolution_date", "id"])
def test_server_managed_fields_are_rejected(valid_body, field):
    valid_body[field] = "x"
    with pytest.raises(ValueError, match="server-managed"):
        validate_new_vulnerability(valid_body)


@pytest.mark.parametrize("asset_id", [0, -3, "1", 1.0, True])
def test_asset_id_must_be_positive_integer(valid_body, asset_id):
    valid_body["affected_asset_id"] = asset_id
    with pytest.raises(ValueError, match="affected_asset_id"):
        validate_new_vulnerability(valid_body)


def test_title_length_boundary(valid_body):
    valid_body["title"] = "x" * 200
    assert validate_new_vulnerability(valid_body)["title"] == "x" * 200
    valid_body["title"] = "x" * 201
    with pytest.raises(ValueError, match="at most 200"):
        validate_new_vulnerability(valid_body)


def test_body_must_be_an_object():
    with pytest.raises(ValueError, match="JSON object"):
        validate_new_vulnerability(["not", "an", "object"])


# Update validation and business rules

def test_empty_update_is_rejected():
    with pytest.raises(ValueError, match="At least one"):
        validate_update({})


def test_unknown_update_field_is_rejected():
    with pytest.raises(ValueError, match="Unsupported"):
        validate_update({"title": "renamed"})


def test_future_resolution_date_is_rejected():
    tomorrow = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    with pytest.raises(ValueError, match="future"):
        validate_update({"resolution_date": tomorrow})


@pytest.mark.parametrize("current, target", [
    ("Open", "Under Investigation"), ("Under Investigation", "In Progress"),
    ("In Progress", "Resolved"), ("Resolved", "Closed"),
])
def test_status_advances_one_stage(current, target):
    updates = apply_update_rules(row(status=current), {"status": target})
    assert updates["status"] == target


@pytest.mark.parametrize("current, target", [
    ("Open", "In Progress"), ("Open", "Resolved"), ("In Progress", "Open"), ("Resolved", "Open"),
])
def test_skipping_or_reversing_status_conflicts(current, target):
    with pytest.raises(VulnerabilityConflict, match="Invalid status transition"):
        apply_update_rules(row(status=current), {"status": target})


def test_closed_record_is_read_only():
    with pytest.raises(VulnerabilityConflict, match="Closed"):
        apply_update_rules(row(status="Closed"), {"description": "late edit"})


def test_resolving_records_resolution_date():
    updates = apply_update_rules(row(status="In Progress"), {"status": "Resolved"})
    assert updates["resolution_date"].endswith("Z")


def test_resolution_date_requires_resolved_status():
    changes = validate_update({"resolution_date": "2026-02-01"})
    with pytest.raises(VulnerabilityConflict, match="Resolved or Closed"):
        apply_update_rules(row(status="Open"), changes)


def test_resolution_date_cannot_precede_creation():
    changes = validate_update({"status": "Resolved", "resolution_date": "2026-01-01"})
    with pytest.raises(ValueError, match="before the creation date"):
        apply_update_rules(row(status="In Progress"), changes)


def test_score_change_must_keep_severity_consistent():
    with pytest.raises(ValueError, match="severity must be Critical"):
        apply_update_rules(row(), {"cvss_score": 9.8})


# Persistence rules (fixture database)

def test_insert_persists_open_record(db, app_context, valid_body):
    created = insert_vulnerability(db, valid_body)
    assert created["status"] == "Open"
    assert created["affected_asset"]["name"] == "unit-server"
    assert db.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0] == 1


def test_duplicate_open_cve_on_same_asset_conflicts(db, app_context, valid_body):
    insert_vulnerability(db, dict(valid_body))
    with pytest.raises(VulnerabilityConflict, match="already being tracked"):
        insert_vulnerability(db, dict(valid_body))


def test_closed_duplicate_can_be_tracked_again(db, app_context, valid_body):
    first = insert_vulnerability(db, dict(valid_body))
    db.execute("UPDATE vulnerabilities SET status = 'Closed' WHERE id = ?", (first["id"],))
    second = insert_vulnerability(db, dict(valid_body))
    assert second["id"] != first["id"]


def test_missing_asset_is_rejected(db, app_context, valid_body):
    valid_body["affected_asset_id"] = 99
    with pytest.raises(ValueError, match="existing asset"):
        insert_vulnerability(db, valid_body)
    assert db.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0] == 0


def test_duplicate_check_uses_index(db):
    plan = db.execute(
        "EXPLAIN QUERY PLAN SELECT 1 FROM vulnerabilities "
        "WHERE cve_identifier = ? AND affected_asset_id = ? AND status != 'Closed'",
        ("CVE-2024-6387", 1),
    ).fetchall()
    assert any("idx_vulnerabilities_cve_asset" in step["detail"] for step in plan)
