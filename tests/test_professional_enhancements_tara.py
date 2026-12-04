
"""Sprint II - Professional cybersecurity enhancements."""

from services.users import routes as users_routes
from services.users.app import app as users_app


def test_login_rate_limit(users_client, accounts, monkeypatch):
    monkeypatch.setitem(
        users_app.config, "LOGIN_RATE_LIMIT", 5
    )
    monkeypatch.setitem(
        users_app.config, "LOGIN_RATE_WINDOW", 60
    )

    print("\nConfigured limit: 5 requests per 60 seconds")

    for attempt in range(1, 6):
        response = users_client.post(
            "/users/login",
            json={
                "username": "employee",
                "password": "WrongPassword"
            }
        )

        print(f"Attempt {attempt}: HTTP {response.status_code}")
        assert response.status_code == 401

    response = users_client.post(
        "/users/login",
        json={
            "username": "employee",
            "password": "ValidPass123"
        }
    )

    print(f"Attempt 6: HTTP {response.status_code}")
    print("Response:", response.get_json())
    print("Retry-After:", response.headers["Retry-After"])

    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0


def test_configurable_limit_and_recovery(
    users_client, accounts, monkeypatch
):
    monkeypatch.setitem(
        users_app.config, "LOGIN_RATE_LIMIT", 2
    )
    monkeypatch.setitem(
        users_app.config, "LOGIN_RATE_WINDOW", 10
    )

    clock = [100.0]

    monkeypatch.setattr(
        users_routes, "monotonic", lambda: clock[0]
    )

    credentials = {
        "username": "employee",
        "password": "ValidPass123"
    }

    print("\nConfigured limit: 2 requests per 10 seconds")

    for attempt in range(1, 3):
        response = users_client.post(
            "/users/login", json=credentials
        )

        print(f"Attempt {attempt}: HTTP {response.status_code}")
        assert response.status_code == 200

    blocked = users_client.post(
        "/users/login", json=credentials
    )

    print(f"Attempt 3: HTTP {blocked.status_code}")
    assert blocked.status_code == 429

    # Verify that another IP has an independent limit.
    other_ip = users_client.post(
        "/users/login",
        json=credentials,
        environ_overrides={"REMOTE_ADDR": "192.0.2.10"}
    )

    print(f"Different IP: HTTP {other_ip.status_code}")
    assert other_ip.status_code == 200

    # Simulate expiration without waiting in real time.
    clock[0] += 11

    recovered = users_client.post(
        "/users/login", json=credentials
    )

    print(f"After window expires: HTTP {recovered.status_code}")
    assert recovered.status_code == 200

import sqlite3
from services.assets import routes as assets_routes


def test_assets_health_and_readiness(assets_client):
    health = assets_client.get("/health")
    ready = assets_client.get("/assets/ready")

    print("\nLiveness check:", health.status_code)
    print("Readiness check:", ready.status_code)
    print("Response:", ready.get_json())

    assert health.status_code == 200
    assert ready.status_code == 200
    assert ready.get_json()["ready"] is True
    assert ready.get_json()["checks"]["database"] == "available"


def test_assets_readiness_failure_and_recovery(
    assets_client, monkeypatch
):
    def unavailable_database():
        raise sqlite3.OperationalError("Synthetic database failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            assets_routes, "get_db", unavailable_database
        )

        health = assets_client.get("/health")
        ready = assets_client.get("/assets/ready")

        print("\nDatabase failure simulated")
        print("Liveness check:", health.status_code)
        print("Readiness check:", ready.status_code)
        print("Response:", ready.get_json())

        assert health.status_code == 200
        assert ready.status_code == 503
        assert ready.get_json()["ready"] is False
        assert ready.get_json()["checks"]["database"] == "unavailable"
        assert "Synthetic database failure" not in ready.get_data(as_text=True)

    recovered = assets_client.get("/assets/ready")

    print("After database recovery:", recovered.status_code)
    print("Response:", recovered.get_json())

    assert recovered.status_code == 200
    assert recovered.get_json()["ready"] is True


from services.incidents import routes as incidents_routes


def test_incidents_analytics(
    incidents_client, auth_headers, monkeypatch
):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row

    try:
        conn.execute("""
            CREATE TABLE incidents (
                severity TEXT,
                status TEXT
            )
        """)

        conn.executemany(
            "INSERT INTO incidents VALUES (?, ?)",
            [
                ("Critical", "Open"),
                ("Critical", "Under Investigation"),
                ("High", "Open"),
                ("Medium", "Resolved"),
                ("Low", "Closed"),
            ]
        )

        monkeypatch.setattr(
            incidents_routes, "get_db", lambda: conn
        )

        response = incidents_client.get(
            "/incidents/analytics",
            headers=auth_headers["ADMIN"]
        )

        print("\nAnalytics HTTP status:", response.status_code)
        print("Analytics response:", response.get_json())

        assert response.status_code == 200

        analytics = response.get_json()["analytics"]

        assert analytics["total_incidents"] == 5
        assert analytics["unresolved_incidents"] == 3

        assert analytics["by_severity"] == {
            "Low": 1,
            "Medium": 1,
            "High": 1,
            "Critical": 2
        }

        assert analytics["by_status"] == {
            "Open": 2,
            "Under Investigation": 1,
            "Mitigated": 0,
            "Resolved": 1,
            "Closed": 1
        }

        conn.execute("DELETE FROM incidents")

        empty = incidents_client.get(
            "/incidents/analytics",
            headers=auth_headers["ADMIN"]
        )

        print("Empty dataset:", empty.get_json())

        assert empty.status_code == 200
        assert empty.get_json()["analytics"]["total_incidents"] == 0
        assert empty.get_json()["analytics"]["unresolved_incidents"] == 0

    finally:
        conn.close()


def test_incidents_analytics_access_control(
    incidents_client, auth_headers
):
    unauthorized = incidents_client.get(
        "/incidents/analytics"
    )

    forbidden = incidents_client.get(
        "/incidents/analytics",
        headers=auth_headers["EMPLOYEE"]
    )

    admin = incidents_client.get(
        "/incidents/analytics",
        headers=auth_headers["ADMIN"]
    )

    auditor = incidents_client.get(
        "/incidents/analytics",
        headers=auth_headers["AUDITOR"]
    )

    print("\nNo authentication:", unauthorized.status_code)
    print("Employee:", forbidden.status_code)
    print("Administrator:", admin.status_code)
    print("Auditor:", auditor.status_code)

    assert unauthorized.status_code == 401
    assert forbidden.status_code == 403
    assert admin.status_code == 200
    assert auditor.status_code == 200


