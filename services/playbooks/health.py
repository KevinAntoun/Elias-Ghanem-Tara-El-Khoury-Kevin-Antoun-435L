"""Health and readiness checks for the Playbook service (Sprint II).

Author: Elias Ghanem (professional enhancement for Service 9).

GET /health (from the shared app factory) is the liveness check: the process
is up and answering HTTP.

GET /ready is the readiness check: it reports whether the service can do
its work now, by checking each required dependency:

- database: the SQLite file opens and the playbooks and response_actions
  tables can be queried;
- users_service: the Users service answers its /health endpoint (Playbooks
  calls Users to validate assigned users).

Every check reports "up" or "down" and its duration in milliseconds. The
response is 200 {"status": "ready"} when all checks are up and 503
{"status": "not ready"} otherwise, so an operator, load balancer or
orchestrator can stop routing traffic to an instance that is not ready.
Failure details are short labels; exception text, paths and credentials are
only written to the service log.
"""

import logging
import sqlite3
import time

import requests
from flask import Blueprint, jsonify

from shared.config import service_url
from shared.database import get_db

LOG = logging.getLogger(__name__)
USERS_TIMEOUT_SECONDS = 2

health_bp = Blueprint("playbooks_health", __name__)


def check_database():
    """Query both Service 9 tables; return (up, detail)."""
    try:
        db = get_db()
        db.execute("SELECT 1 FROM playbooks LIMIT 1").fetchall()
        db.execute("SELECT 1 FROM response_actions LIMIT 1").fetchall()
        return True, "playbooks and response_actions tables are readable"
    except sqlite3.Error as exc:
        LOG.warning("Readiness: database check failed: %s", exc)
        return False, "database query failed"


def check_users_service():
    """Call the Users service /health endpoint; return (up, detail)."""
    try:
        response = requests.get(f"{service_url('users')}/health", timeout=USERS_TIMEOUT_SECONDS)
        if response.status_code == 200:
            return True, "Users service is healthy"
        return False, f"Users service returned HTTP {response.status_code}"
    except requests.Timeout:
        LOG.warning("Readiness: Users service timed out")
        return False, f"Users service did not answer within {USERS_TIMEOUT_SECONDS} seconds"
    except requests.RequestException as exc:
        LOG.warning("Readiness: Users service unreachable: %s", exc)
        return False, "Users service is unreachable"


CHECKS = {"database": check_database, "users_service": check_users_service}


@health_bp.get("/ready")
def readiness():
    """GET /ready: report whether every required dependency is available.

    Author: Elias Ghanem.

    Public like /health (no secrets are returned). Returns 200 when ready
    and 503 when at least one dependency is down.
    """
    checks = {}
    for name, check in CHECKS.items():
        start = time.perf_counter()
        up, detail = check()
        checks[name] = {
            "status": "up" if up else "down",
            "detail": detail,
            "duration_ms": round((time.perf_counter() - start) * 1000, 1),
        }
    ready = all(check["status"] == "up" for check in checks.values())
    return jsonify({
        "status": "ready" if ready else "not ready",
        "service": "playbooks",
        "checks": checks,
    }), 200 if ready else 503
