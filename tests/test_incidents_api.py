"""Incidents API: reporting, read scope, assignment, lifecycle and investigation notes."""


def incident_body(asset_id):
    return {
        "title": "Suspicious login", "description": "Repeated failed authentication attempts",
        "category": "Unauthorized Access", "severity": "High", "affected_asset_id": asset_id,
    }


def test_create_as_employee_and_db_record(incidents_client, db, accounts, asset_id, auth_headers):
    r = incidents_client.post("/incidents", headers=auth_headers["EMPLOYEE"], json=incident_body(asset_id))
    assert r.status_code == 201
    record = r.get_json()["incident"]
    assert record["reporter_id"] == accounts["EMPLOYEE"]
    assert record["status"] == "Open"
    assert db.execute("SELECT id FROM incidents WHERE id = ?", (record["id"],)).fetchone() is not None


def test_create_validations_and_permissions(incidents_client, accounts, asset_id, auth_headers):
    valid = incident_body(asset_id)
    assert incidents_client.post("/incidents", json=valid).status_code == 401
    assert incidents_client.post("/incidents", headers=auth_headers["ANALYST"], json=valid).status_code == 403
    assert incidents_client.post("/incidents", headers=auth_headers["EMPLOYEE"], json={**valid, "severity": "Extreme"}).status_code == 400
    assert incidents_client.post("/incidents", headers=auth_headers["EMPLOYEE"], json={**valid, "affected_asset_id": 999999}).status_code == 400
    assert incidents_client.post("/incidents", headers=auth_headers["EMPLOYEE"], json={**valid, "reporter_id": accounts["ADMIN"]}).status_code == 403


def test_list_detail_scope_and_missing(incidents_client, db, accounts, incident_id, auth_headers):
    assert incidents_client.get("/incidents", headers=auth_headers["ADMIN"]).status_code == 200
    assert incidents_client.get("/incidents", headers=auth_headers["AUDITOR"]).status_code == 200
    assert incidents_client.get("/incidents", headers=auth_headers["EMPLOYEE"]).status_code == 403
    for role in ("ADMIN", "AUDITOR", "ANALYST", "EMPLOYEE"):
        assert incidents_client.get(f"/incidents/{incident_id}", headers=auth_headers[role]).status_code == 200
    assert incidents_client.get("/incidents/999999", headers=auth_headers["ADMIN"]).status_code == 404
    db.execute("UPDATE incidents SET assigned_analyst_id = NULL WHERE id = ?", (incident_id,))
    db.commit()
    assert incidents_client.get(f"/incidents/{incident_id}", headers=auth_headers["ANALYST"]).status_code == 403


def test_assign_analyst_and_reject_other_roles(incidents_client, db, accounts, incident_id, auth_headers):
    url = f"/incidents/{incident_id}/assign"
    assert incidents_client.put(url, headers=auth_headers["EMPLOYEE"], json={"assigned_analyst_id": accounts["ANALYST"]}).status_code == 403
    assert incidents_client.put(url, headers=auth_headers["ADMIN"], json={"assigned_analyst_id": accounts["EMPLOYEE"]}).status_code == 400
    assert incidents_client.put("/incidents/999999/assign", headers=auth_headers["ADMIN"], json={"assigned_analyst_id": accounts["ANALYST"]}).status_code == 404
    assert incidents_client.put(url, headers=auth_headers["ADMIN"], json={"assigned_analyst_id": accounts["ANALYST"]}).status_code == 200
    assert db.execute("SELECT assigned_analyst_id FROM incidents WHERE id = ?", (incident_id,)).fetchone()[0] == accounts["ANALYST"]


def test_status_progression_and_skip_rejected(incidents_client, db, incident_id, auth_headers):
    url = f"/incidents/{incident_id}/status"
    assert incidents_client.put(url, headers=auth_headers["EMPLOYEE"], json={"status": "Under Investigation"}).status_code == 403
    assert incidents_client.put(url, headers=auth_headers["ADMIN"], json={"status": "Closed"}).status_code == 409
    for value in ("Under Investigation", "Mitigated", "Resolved", "Closed"):
        r = incidents_client.put(url, headers=auth_headers["ANALYST"], json={"status": value})
        assert r.status_code == 200, r.get_json()
    row = db.execute("SELECT status, resolution_date FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    assert row["status"] == "Closed"
    assert row["resolution_date"] is not None
    assert incidents_client.put(url, headers=auth_headers["ADMIN"], json={"status": "Closed"}).status_code == 409


def test_unassigned_analyst_cannot_change_status(incidents_client, db, incident_id, auth_headers):
    db.execute("UPDATE incidents SET assigned_analyst_id = NULL WHERE id = ?", (incident_id,))
    db.commit()
    assert incidents_client.put(f"/incidents/{incident_id}/status", headers=auth_headers["ANALYST"], json={"status": "Under Investigation"}).status_code == 403


def test_note_persistence_permission_and_closed_rejection(incidents_client, db, incident_id, auth_headers):
    url = f"/incidents/{incident_id}/notes"
    assert incidents_client.post(url, headers=auth_headers["EMPLOYEE"], json={"content": "test"}).status_code == 403
    assert incidents_client.post(url, headers=auth_headers["ADMIN"], json={"content": "  "}).status_code == 400
    r = incidents_client.post(url, headers=auth_headers["ANALYST"], json={"content": "Checked logs"})
    assert r.status_code == 201
    assert db.execute("SELECT content FROM investigation_notes WHERE id = ?", (r.get_json()["note"]["id"],)).fetchone()[0] == "Checked logs"
    detail = incidents_client.get(f"/incidents/{incident_id}", headers=auth_headers["ADMIN"])
    assert len(detail.get_json()["incident"]["investigation_notes"]) == 1
    db.execute("UPDATE incidents SET status = 'Closed' WHERE id = ?", (incident_id,))
    db.commit()
    assert incidents_client.post(url, headers=auth_headers["ADMIN"], json={"content": "late"}).status_code == 409


# ============================================================
# SPRINT II - Additional Incidents Service Tests
# ============================================================

import pytest
import sqlite3


@pytest.mark.parametrize("invalid_severity", [
    "Extreme",
    "",
    None,
    123,
    "INVALID",
    [],
    {},
])
def test_sprint2_invalid_severity(
    incidents_client, asset_id, auth_headers, invalid_severity
):
    payload = incident_body(asset_id)
    payload["severity"] = invalid_severity

    response = incidents_client.post(
        "/incidents",
        headers=auth_headers["EMPLOYEE"],
        json=payload,
    )

    assert response.status_code == 400


@pytest.mark.parametrize("invalid_title", [
    "",
    "   ",
    None,
])
def test_sprint2_invalid_title(
    incidents_client, asset_id, auth_headers, invalid_title
):
    payload = incident_body(asset_id)
    payload["title"] = invalid_title

    response = incidents_client.post(
        "/incidents",
        headers=auth_headers["EMPLOYEE"],
        json=payload,
    )

    assert response.status_code == 400


def test_sprint2_malformed_json(
    incidents_client, auth_headers
):
    response = incidents_client.post(
        "/incidents",
        headers=auth_headers["EMPLOYEE"],
        data="{invalid json",
        content_type="application/json",
    )

    assert response.status_code == 400


def test_sprint2_invalid_authentication(incidents_client):
    response = incidents_client.get(
        "/incidents",
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert response.status_code == 401


def test_sprint2_rejected_transition_preserves_status(
    incidents_client, db, incident_id, auth_headers
):
    response = incidents_client.put(
        f"/incidents/{incident_id}/status",
        headers=auth_headers["ADMIN"],
        json={"status": "Closed"},
    )

    assert response.status_code == 409

    record = db.execute(
        "SELECT status FROM incidents WHERE id = ?",
        (incident_id,),
    ).fetchone()

    assert record["status"] == "Open"


def test_sprint2_rejected_assignment_preserves_analyst(
    incidents_client, db, accounts, incident_id, auth_headers
):
    response = incidents_client.put(
        f"/incidents/{incident_id}/assign",
        headers=auth_headers["ADMIN"],
        json={"assigned_analyst_id": accounts["EMPLOYEE"]},
    )

    assert response.status_code == 400

    record = db.execute(
        "SELECT assigned_analyst_id FROM incidents WHERE id = ?",
        (incident_id,),
    ).fetchone()

    assert record["assigned_analyst_id"] == accounts["ANALYST"]


def test_sprint2_foreign_key_exception(
    db, incident_id, accounts
):
    missing_asset_id = 999999

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            """
            INSERT INTO incidents
            (title, description, category, severity,
             reporter_id, affected_asset_id, status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "Invalid incident",
                "Invalid asset reference",
                "Malware",
                "High",
                accounts["EMPLOYEE"],
                missing_asset_id,
                "Open",
            ),
        )
        db.commit()

    db.rollback()


def test_sprint2_rejected_note_not_persisted(
    incidents_client, db, incident_id, auth_headers
):
    before = db.execute(
        "SELECT COUNT(*) FROM investigation_notes"
    ).fetchone()[0]

    response = incidents_client.post(
        f"/incidents/{incident_id}/notes",
        headers=auth_headers["EMPLOYEE"],
        json={"content": "Unauthorized note"},
    )

    assert response.status_code == 403

    after = db.execute(
        "SELECT COUNT(*) FROM investigation_notes"
    ).fetchone()[0]

    assert before == after


from services.incidents import routes as incidents_routes
from unittest.mock import Mock


@pytest.mark.parametrize(
    "value, expected",
    [
        (1, True),
        (0, False),
        (-1, False),
        (True, False),
        ("1", False),
        (None, False),
        (1.0, False),
    ],
)
def test_sprint2_positive_id_validation(value, expected):
    assert incidents_routes._positive_id(value) == expected


@pytest.mark.parametrize(
    "value, limit, expected",
    [
        ("A" * 150, 150, True),
        ("A" * 151, 150, False),
        ("A" * 5000, 5000, True),
        ("A" * 5001, 5000, False),
        ("A" * 100, 100, True),
        ("A" * 101, 100, False),
        ("   ", 150, False),
        (None, 150, False),
        ("  X  ", 1, True),
    ],
)
def test_sprint2_text_boundaries(value, limit, expected):
    assert incidents_routes._text(value, limit) == expected


@pytest.mark.parametrize(
    "role, actor_id, expected",
    [
        ("ADMIN", 99, True),
        ("AUDITOR", 99, True),
        ("ANALYST", 2, True),
        ("ANALYST", 99, False),
        ("EMPLOYEE", 3, True),
        ("EMPLOYEE", 99, False),
        ("UNKNOWN", 99, False),
    ],
)
def test_sprint2_incident_visibility(role, actor_id, expected):
    incident = {
        "assigned_analyst_id": 2,
        "reporter_id": 3,
    }

    actor = {
        "role": role,
        "id": actor_id,
    }

    assert incidents_routes._visible(incident, actor) == expected


def test_sprint2_database_unavailable(
    incidents_client, auth_headers, monkeypatch
):
    def unavailable_database():
        raise sqlite3.OperationalError(
            "Simulated database failure"
        )

    monkeypatch.setattr(
        incidents_routes,
        "get_db",
        unavailable_database,
    )

    response = incidents_client.get(
        "/incidents",
        headers=auth_headers["ADMIN"],
    )

    assert response.status_code == 503
    assert response.get_json()["status"] == "error"
    assert response.get_json()["message"] == "Database unavailable."


def test_sprint2_note_failure_and_rollback(
    incidents_client, incident_id, auth_headers, monkeypatch
):
    failed_connection = Mock()

    failed_connection.execute.side_effect = (
        sqlite3.OperationalError("Simulated write failure")
    )

    monkeypatch.setattr(
        incidents_routes,
        "get_db",
        lambda: failed_connection,
    )

    monkeypatch.setattr(
        incidents_routes,
        "_incident",
        lambda conn, incident_id: {
            "status": "Open",
            "assigned_analyst_id": None,
        },
    )

    response = incidents_client.post(
        f"/incidents/{incident_id}/notes",
        headers=auth_headers["ADMIN"],
        json={"content": "Test investigation note"},
    )

    assert response.status_code == 503
    assert response.get_json()["status"] == "error"
    assert "Simulated write failure" not in (
        response.get_json()["message"]
    )

    failed_connection.rollback.assert_called_once()
    failed_connection.commit.assert_not_called()
