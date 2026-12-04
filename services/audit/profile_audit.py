"""Compare authenticated audit queries with and without their Sprint II indexes."""

import argparse
import cProfile
import os
import pstats
import secrets
import sqlite3
from statistics import median
from time import perf_counter
from unittest.mock import patch

from flask import g

from services.audit.app import app
from services.audit.routes import get_user_logs, search_logs
from shared.auth import create_access_token
from shared.config import PROJECT_ROOT


QUERIES = {
    "user history": ("/logs/user/2", {}),
    "severity": ("/logs/search", {"severity": "Critical"}),
    "service and severity": ("/logs/search", {"related_service": "users", "severity": "Critical"}),
}
AUDIT_INDEXES = ("idx_logs_user", "idx_logs_severity", "idx_logs_service_severity")


def seed(db, rows):
    schema = PROJECT_ROOT / "database" / "schema.sql"
    db.executescript(schema.read_text(encoding="utf-8"))
    db.executemany(
        """INSERT INTO users (id, full_name, username, email, password_hash, role)
           VALUES (?, ?, ?, ?, 'unused', 'AUDITOR')""",
        ((i, f"Profile User {i}", f"profile_{i}", f"profile_{i}@example.test") for i in (1, 2, 3)),
    )
    db.executemany(
        """INSERT INTO logs (user_id, action, description, severity, related_service)
           VALUES (?, 'PROFILE_EVENT', ?, ?, ?)""",
        (
            (
                2 if i % 263 == 0 else 3,
                f"Synthetic audit event {i}.",
                "Critical" if i % 227 == 0 else "Information",
                ("users", "incidents", "threats", "assets")[i % 4],
            )
            for i in range(rows)
        ),
    )
    db.commit()


def request_logs(client, headers, path, filters):
    response = client.get(path, headers=headers, query_string=filters)
    if response.status_code != 200:
        raise RuntimeError(f"Audit query returned HTTP {response.status_code}")
    return response


def measure(client, headers, db, iterations):
    for name, (path, filters) in QUERIES.items():
        statements = []
        db.set_trace_callback(statements.append)
        try:
            response = request_logs(client, headers, path, filters)
        finally:
            db.set_trace_callback(None)
        sql = next(statement for statement in statements if "FROM logs WHERE" in statement)
        print(f"{name}: {response.json['count']} matches")
        for step in db.execute("EXPLAIN QUERY PLAN " + sql):
            print(f"  {step['detail']}")

        durations = []
        for _ in range(iterations):
            start = perf_counter()
            request_logs(client, headers, path, filters)
            durations.append((perf_counter() - start) * 1000)
        print(f"  median: {median(durations):.3f} ms over {iterations} requests")


def profile(mode, workload):
    if mode == "cpu":
        with cProfile.Profile() as profiler:
            workload()
        pstats.Stats(profiler).strip_dirs().sort_stats("cumulative").print_stats(25)
    elif mode == "line":
        from line_profiler import LineProfiler

        profiler = LineProfiler(get_user_logs.__wrapped__, search_logs.__wrapped__)
        profiler.runcall(workload)
        profiler.print_stats()
    elif mode == "memory":
        from memory_profiler import LineProfiler, show_results

        profiler = LineProfiler()
        profiler.add_function(get_user_logs.__wrapped__)
        profiler.add_function(search_logs.__wrapped__)
        profiler(workload)()
        show_results(profiler)
    else:
        workload()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=100_000)
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--without-indexes", action="store_true")
    parser.add_argument("--profile", choices=("cpu", "line", "memory"))
    args = parser.parse_args()
    if args.rows < 1 or args.iterations < 1:
        parser.error("rows and iterations must be positive")

    print(f"SQLite {sqlite3.sqlite_version}, {args.rows:,} synthetic audit events")
    with (
        app.app_context(),
        patch.dict(os.environ, {"JWT_SECRET": secrets.token_urlsafe(48)}),
        patch.dict(app.config, {"TESTING": True}),
    ):
        db = g.db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        seed(db, args.rows)
        if args.without_indexes:
            for name in AUDIT_INDEXES:
                db.execute(f"DROP INDEX IF EXISTS {name}")
        db.execute("ANALYZE")
        headers = {"Authorization": f"Bearer {create_access_token(1)}"}
        client = app.test_client()
        profile(args.profile, lambda: measure(client, headers, db, args.iterations))


if __name__ == "__main__":
    main()
