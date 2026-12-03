"""Assets API: CRUD, scoped search, owner checks, and relationship constraints."""


def body(owner):
    return {
        "name": "New Router", "asset_type": "Network Equipment",
        "ip_address": "10.2.3.4", "operating_system": "NetworkOS",
        "department": "IT", "owner_id": owner,
        "location": "Office", "criticality": "High", "status": "Active",
    }


def test_create_and_database_persistence(assets_client, db, accounts, auth_headers):
    r = assets_client.post("/assets", headers=auth_headers["ADMIN"], json=body(accounts["EMPLOYEE"]))
    assert r.status_code == 201
    asset = r.get_json()["asset"]
    assert asset["name"] == "New Router"
    assert db.execute("SELECT owner_id FROM assets WHERE id = ?", (asset["id"],)).fetchone()[0] == accounts["EMPLOYEE"]


def test_create_validation_and_permissions(assets_client, accounts, auth_headers):
    valid = body(accounts["EMPLOYEE"])
    assert assets_client.post("/assets", json=valid).status_code == 401
    assert assets_client.post("/assets", headers=auth_headers["EMPLOYEE"], json=valid).status_code == 403
    assert assets_client.post("/assets", headers=auth_headers["ADMIN"], json={**valid, "ip_address": "999.2.3.4"}).status_code == 400
    assert assets_client.post("/assets", headers=auth_headers["ADMIN"], json={**valid, "owner_id": 999999}).status_code == 400
    assert assets_client.post("/assets", headers=auth_headers["ADMIN"], json={**valid, "criticality": "Extreme"}).status_code == 400
    assert assets_client.post("/assets", headers=auth_headers["ADMIN"], json={"name": "Incomplete"}).status_code == 400


def test_list_and_detail(assets_client, asset_id, auth_headers):
    assert assets_client.get("/assets", headers=auth_headers["ADMIN"]).status_code == 200
    assert assets_client.get("/assets", headers=auth_headers["AUDITOR"]).status_code == 200
    assert assets_client.get("/assets", headers=auth_headers["EMPLOYEE"]).status_code == 403
    r = assets_client.get(f"/assets/{asset_id}", headers=auth_headers["ADMIN"])
    assert r.status_code == 200
    assert r.get_json()["asset"]["id"] == asset_id
    assert assets_client.get("/assets/999999", headers=auth_headers["ADMIN"]).status_code == 404


def test_search_and_invalid_search(assets_client, asset_id, auth_headers):
    r = assets_client.get("/assets/search?name=Fixture", headers=auth_headers["ADMIN"])
    assert r.status_code == 200
    assert any(a["id"] == asset_id for a in r.get_json()["assets"])
    assert assets_client.get("/assets/search?criticality=High", headers=auth_headers["AUDITOR"]).status_code == 200
    assert assets_client.get("/assets/search?unknown=x", headers=auth_headers["ADMIN"]).status_code == 400
    assert assets_client.get("/assets/search", headers=auth_headers["ADMIN"]).status_code == 400
    assert assets_client.get("/assets/search?name=Fixture", headers=auth_headers["EMPLOYEE"]).status_code == 403


def test_analyst_sees_only_assigned_incident_assets(assets_client, db, accounts, asset_id, incident_id, auth_headers):
    assert assets_client.get(f"/assets/{asset_id}", headers=auth_headers["ANALYST"]).status_code == 200
    r = assets_client.get("/assets/search?name=Fixture", headers=auth_headers["ANALYST"])
    assert [a["id"] for a in r.get_json()["assets"]] == [asset_id]
    cur = db.execute("INSERT INTO assets (name, asset_type, owner_id, criticality) VALUES (?, ?, ?, ?)",
                     ("Unrelated asset", "Server", accounts["EMPLOYEE"], "Low"))
    db.commit()
    assert assets_client.get(f"/assets/{cur.lastrowid}", headers=auth_headers["ANALYST"]).status_code == 403


def test_update_valid_invalid_and_permissions(assets_client, db, asset_id, auth_headers):
    url = f"/assets/{asset_id}"
    assert assets_client.put(url, headers=auth_headers["EMPLOYEE"], json={"status": "Inactive"}).status_code == 403
    assert assets_client.put(url, headers=auth_headers["ADMIN"], json={"criticality": "Impossible"}).status_code == 400
    assert assets_client.put("/assets/999999", headers=auth_headers["ADMIN"], json={"status": "Inactive"}).status_code == 404
    r = assets_client.put(url, headers=auth_headers["ADMIN"], json={"status": "Under Maintenance"})
    assert r.status_code == 200
    assert db.execute("SELECT status FROM assets WHERE id = ?", (asset_id,)).fetchone()[0] == "Under Maintenance"


def test_delete_and_fk_constraint(assets_client, db, accounts, asset_id, incident_id, auth_headers):
    assert assets_client.delete(f"/assets/{asset_id}", headers=auth_headers["EMPLOYEE"]).status_code == 403
    assert assets_client.delete(f"/assets/{asset_id}", headers=auth_headers["ADMIN"]).status_code == 409
    cur = db.execute("INSERT INTO assets (name, asset_type, owner_id, criticality) VALUES (?, ?, ?, ?)",
                     ("Disposable", "Laptop", accounts["EMPLOYEE"], "Low"))
    db.commit()
    uid = cur.lastrowid
    assert assets_client.delete(f"/assets/{uid}", headers=auth_headers["ADMIN"]).status_code == 200
    assert db.execute("SELECT id FROM assets WHERE id = ?", (uid,)).fetchone() is None
    assert assets_client.delete("/assets/999999", headers=auth_headers["ADMIN"]).status_code == 404


# ============================================================
# SPRINT II - Additional Assets Service Tests
# ============================================================

import pytest
import sqlite3


@pytest.mark.parametrize(
    "invalid_ip",
    [
        "256.0.0.1",
        "192.168.1",
        "192.168.1.256",
        "invalid-ip",
        "192.168.-1.1",
    ],
)
def test_sprint2_invalid_ip_addresses(
    assets_client, accounts, auth_headers, invalid_ip
):
    payload = body(accounts["EMPLOYEE"])
    payload["ip_address"] = invalid_ip

    response = assets_client.post(
        "/assets",
        headers=auth_headers["ADMIN"],
        json=payload,
    )

    assert response.status_code == 400


@pytest.mark.parametrize("invalid_name", ["", "   ", None])
def test_sprint2_invalid_asset_name(
    assets_client, accounts, auth_headers, invalid_name
):
    payload = body(accounts["EMPLOYEE"])
    payload["name"] = invalid_name

    response = assets_client.post(
        "/assets",
        headers=auth_headers["ADMIN"],
        json=payload,
    )

    assert response.status_code == 400


def test_sprint2_malformed_json(assets_client, auth_headers):
    response = assets_client.post(
        "/assets",
        headers=auth_headers["ADMIN"],
        data="{invalid json",
        content_type="application/json",
    )

    assert response.status_code == 400


def test_sprint2_invalid_authentication(assets_client):
    response = assets_client.get(
        "/assets",
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert response.status_code == 401


def test_sprint2_rejected_update_preserves_data(
    assets_client, db, asset_id, auth_headers
):
    original = db.execute(
        "SELECT criticality FROM assets WHERE id = ?",
        (asset_id,),
    ).fetchone()[0]

    response = assets_client.put(
        f"/assets/{asset_id}",
        headers=auth_headers["ADMIN"],
        json={"criticality": "INVALID"},
    )

    assert response.status_code == 400

    current = db.execute(
        "SELECT criticality FROM assets WHERE id = ?",
        (asset_id,),
    ).fetchone()[0]

    assert current == original


def test_sprint2_foreign_key_exception(
    db, asset_id, incident_id
):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "DELETE FROM assets WHERE id = ?",
            (asset_id,),
        )
        db.commit()

    db.rollback()

    assert db.execute(
        "SELECT id FROM assets WHERE id = ?",
        (asset_id,),
    ).fetchone() is not None


def test_sprint2_failed_deletion_preserves_asset(
    assets_client, db, asset_id, incident_id, auth_headers
):
    response = assets_client.delete(
        f"/assets/{asset_id}",
        headers=auth_headers["ADMIN"],
    )

    assert response.status_code == 409

    assert db.execute(
        "SELECT id FROM assets WHERE id = ?",
        (asset_id,),
    ).fetchone() is not None

    assert db.execute(
        "SELECT affected_asset_id FROM incidents WHERE id = ?",
        (incident_id,),
    ).fetchone()[0] == asset_id



from services.assets import routes as assets_routes
from unittest.mock import Mock


@pytest.mark.parametrize(
    "length, expected_valid",
    [
        (255, True),
        (256, False),
    ],
)
def test_sprint2_asset_name_length(length, expected_valid):
    cleaned, error = assets_routes._validate_fields(
        {"name": "A" * length}
    )

    assert (error is None) == expected_valid


@pytest.mark.parametrize(
    "invalid_owner",
    [0, -1, True, "1", None],
)
def test_sprint2_owner_id_validation(invalid_owner):
    cleaned, error = assets_routes._validate_fields(
        {"owner_id": invalid_owner}
    )

    assert cleaned is None
    assert error == "owner_id must be a positive integer."


def test_sprint2_normalization_and_defaults():
    payload = {
        "name": "  Test Server  ",
        "asset_type": "Server",
        "owner_id": 1,
        "criticality": "High",
        "ip_address": "2001:0db8:0000:0000:0000:0000:0000:0001",
        "location": None,
    }

    cleaned, error = assets_routes._validate_fields(
        payload,
        creating=True,
    )

    assert error is None
    assert cleaned["name"] == "Test Server"
    assert cleaned["ip_address"] == "2001:db8::1"
    assert cleaned["status"] == "Active"
    assert cleaned["location"] is None


def test_sprint2_unsupported_field():
    cleaned, error = assets_routes._validate_fields(
        {"unknown_field": "test"}
    )

    assert cleaned is None
    assert "Unsupported field" in error


def test_sprint2_database_failure_and_rollback(
    assets_client, accounts, auth_headers, monkeypatch
):
    failed_connection = Mock()

    failed_connection.execute.side_effect = (
        sqlite3.DatabaseError("Simulated internal database error")
    )

    monkeypatch.setattr(
        assets_routes,
        "get_db",
        lambda: failed_connection,
    )

    monkeypatch.setattr(
        assets_routes,
        "_owner_exists",
        lambda conn, owner_id: True,
    )

    response = assets_client.post(
        "/assets",
        headers=auth_headers["ADMIN"],
        json=body(accounts["EMPLOYEE"]),
    )

    assert response.status_code == 500
    assert response.get_json()["status"] == "error"

    assert "Simulated internal database error" not in (
        response.get_json()["message"]
    )

    failed_connection.rollback.assert_called_once()
    failed_connection.commit.assert_not_called()

