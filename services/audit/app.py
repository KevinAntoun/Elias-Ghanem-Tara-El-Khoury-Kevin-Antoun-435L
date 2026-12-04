"""Start the audit Flask service: python -m services.audit.app"""

import os
import sqlite3

from flask import jsonify

from shared.app_factory import create_app
from shared.config import service_port
from shared.database import get_db
from shared.reference_client import ReferenceUnavailable, lookup_user
from .routes import bp

app = create_app("audit", [bp])


@app.get("/ready")
def readiness():
    """Check the audit schema and the authenticated Users reference endpoint."""
    try:
        db = get_db()
        db.execute("SELECT id FROM logs LIMIT 1").fetchone()
        db.execute("SELECT id FROM users LIMIT 1").fetchone()
    except sqlite3.DatabaseError:
        return jsonify({"status": "error", "message": "Audit storage is unavailable."}), 503

    try:
        # A reference lookup for zero checks the dependency without needing a seeded user.
        lookup_user(0)
    except ReferenceUnavailable:
        return jsonify({"status": "error", "message": "The Users service is unavailable."}), 503

    return jsonify({"status": "ok", "service": "audit"}), 200


if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=service_port("audit"), debug=False, use_reloader=False)
