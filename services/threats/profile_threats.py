"""Benchmark and profile the authenticated Threat Intelligence search route."""

import argparse
import cProfile
import os
from pathlib import Path
import pstats
import secrets
import sqlite3
from statistics import median
from time import perf_counter
import tracemalloc
from unittest.mock import patch

from flask import g

from services.threats.app import app
from services.threats.routes import search_threats
from shared.auth import create_access_token


SEARCHES = {
    "severity": {"severity": "Critical"},
    "type and severity": {"threat_type": "Domain", "severity": "Critical"},
    "severity and source": {"severity": "Critical", "source": "external"},
}
SEARCH_INDEXES = ("idx_threats_severity", "idx_threats_type_severity")


def seed(db, rows):
    schema = Path(__file__).resolve().parents[2] / "database" / "schema.sql"
    db.executescript(schema.read_text(encoding="utf-8"))
    db.execute(
        """INSERT INTO users (id, full_name, username, email, password_hash, role)
        VALUES (1, 'Profile Analyst', 'profile', 'profile@example.test', 'unused', 'ANALYST')"""
    )
    db.executemany(
        """INSERT INTO threats (threat_type, threat_value, severity, source)
        VALUES (?, ?, ?, ?)""",
        (
            (
                "Domain" if i % 2 else "Other indicators",
                f"indicator-{i}.example.test",
                "Critical" if i % 251 == 0 else ("Low", "Medium", "High")[i % 3],
                "External feed" if i % 3 == 0 else "Internal monitoring",
            )
            for i in range(rows)
        ),
    )
    db.commit()


def request_search(client, headers, filters):
    response = client.get("/threats/search", headers=headers, query_string=filters)
    if response.status_code != 200:
        raise RuntimeError(f"Threat search returned HTTP {response.status_code}")
    return response


def measure(client, headers, db, iterations):
    for name, filters in SEARCHES.items():
        statements = []
        db.set_trace_callback(statements.append)
        try:
            response = request_search(client, headers, filters)
        finally:
            db.set_trace_callback(None)
        sql = next(statement for statement in statements if "FROM threats WHERE" in statement)
        plan = db.execute("EXPLAIN QUERY PLAN " + sql)
        print(f"{name}: {response.json['count']} matches")
        for step in plan:
            print(f"  {step['detail']}")

        durations = []
        for _ in range(iterations):
            start = perf_counter()
            request_search(client, headers, filters)
            durations.append((perf_counter() - start) * 1000)
        print(f"  median: {median(durations):.3f} ms over {iterations} requests")


def profile(mode, workload):
    if mode == "cpu":
        with cProfile.Profile() as profiler:
            workload()
        pstats.Stats(profiler).strip_dirs().sort_stats("cumulative").print_stats(20)
    elif mode == "line":
        from line_profiler import LineProfiler

        profiler = LineProfiler(search_threats.__wrapped__)
        profiler.runcall(workload)
        profiler.print_stats()
    elif mode == "memory":
        tracemalloc.start()
        try:
            workload()
            _, peak = tracemalloc.get_traced_memory()
            print(f"Peak traced Python allocations: {peak / 1024:.1f} KiB")
        finally:
            tracemalloc.stop()
    else:
        workload()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=100_000)
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--without-search-indexes", action="store_true")
    parser.add_argument("--profile", choices=("cpu", "line", "memory"))
    args = parser.parse_args()
    if args.rows < 1 or args.iterations < 1:
        parser.error("rows and iterations must be positive")

    print(f"SQLite {sqlite3.sqlite_version}, {args.rows:,} seeded threat indicators")
    with (
        app.app_context(),
        patch.dict(os.environ, {"JWT_SECRET": secrets.token_urlsafe(48)}),
        patch.dict(app.config, {"TESTING": True}),
    ):
        db = g.db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        seed(db, args.rows)
        if args.without_search_indexes:
            for name in SEARCH_INDEXES:
                db.execute(f"DROP INDEX IF EXISTS {name}")
        db.execute("ANALYZE")
        headers = {"Authorization": f"Bearer {create_access_token(1)}"}
        client = app.test_client()
        profile(args.profile, lambda: measure(client, headers, db, args.iterations))


if __name__ == "__main__":
    main()
