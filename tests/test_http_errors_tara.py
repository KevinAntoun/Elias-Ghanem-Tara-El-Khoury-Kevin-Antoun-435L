
"""Sprint II HTTP error handling tests."""

import sqlite3

import pytest

from services.users import routes as users_routes
from services.assets import routes as assets_routes
from services.incidents import routes as incidents_routes


@pytest.mark.parametrize(
    "service, routes, endpoint",
    [
        ("users", users_routes, "/users"),
        ("assets", assets_routes, "/assets"),
        ("incidents", incidents_routes, "/incidents"),
    ],
)
@pytest.mark.parametrize(
    "exception_type, expected_status, expected_message",
    [
        (
            sqlite3.OperationalError,
            503,
            "Database unavailable.",
        ),
        (
            sqlite3.DatabaseError,
            500,
            "Internal server error.",
        ),
    ],
)
def test_database_http_error(
    service,
    routes,
    endpoint,
    exception_type,
    expected_status,
    expected_message,
    request,
    auth_headers,
    monkeypatch,
):
    client = request.getfixturevalue(f"{service}_client")

    def simulate_failure():
        raise exception_type("Confidential internal details")

    monkeypatch.setattr(
        routes,
        "get_db",
        simulate_failure,
    )

    response = client.get(
        endpoint,
        headers=auth_headers["ADMIN"],
    )

    assert response.status_code == expected_status

    assert response.get_json() == {
        "status": "error",
        "message": expected_message,
    }

    assert "Confidential internal details" not in (
        response.get_data(as_text=True)
    )
