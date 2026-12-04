
"""Consistent database error responses for Sprint II."""

import sqlite3

from flask import current_app, jsonify


def database_error_response(error):
    """Distinguish operational failures from internal errors."""

    if isinstance(error, sqlite3.OperationalError):
        return jsonify({
            "status": "error",
            "message": "Database unavailable."
        }), 503

    current_app.logger.error(
        "Unexpected internal database error",
        exc_info=True,
    )

    return jsonify({
        "status": "error",
        "message": "Internal server error."
    }), 500
