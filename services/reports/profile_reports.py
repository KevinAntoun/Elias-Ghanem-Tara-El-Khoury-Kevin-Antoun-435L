"""Profile authenticated Reports requests against fixed synthetic source payloads."""

import argparse
import cProfile
import hashlib
import os
import pstats
from random import Random
import secrets
import sqlite3
from statistics import median
from time import perf_counter
from unittest.mock import patch

from flask import g

from services.reports.app import app
from services.reports.routes import _common_actions, _latest_threats, _require_fields
from shared.auth import create_access_token
from shared.config import PROJECT_ROOT


REPORTS = ("incidents", "threats", "activity")
FUNCTIONS = (_require_fields, _latest_threats, _common_actions)


def sample_sources(size):
    severities = ("Low", "Medium", "High", "Critical")
    statuses = ("Open", "In Progress", "Resolved")
    random = Random(435)
    incidents = [
        {"id": i, "severity": severities[i % 4], "status": statuses[i % 3]}
        for i in range(1, size + 1)
    ]
    threats = [
        {"id": i, "severity": severities[i % 4], "threat_type": "Domain",
         "created_at": f"2026-11-{random.randrange(1, 29):02d}T{random.randrange(24):02d}:00:00Z"}
        for i in range(1, size + 1)
    ]
    logs = [
        {"action": "LOGIN_SUCCESS" if i % 10 == 0 else f"SYNTHETIC_ACTION_{i}"}
        for i in range(1, size + 1)
    ]
    return {
        "incidents": {"incidents": incidents, "count": size},
        "threats": {"threats": threats, "count": size},
        "audit": {"logs": logs, "count": size},
    }


def measure(client, headers, iterations):
    for name in REPORTS:
        samples = []
        for _ in range(iterations):
            start = perf_counter()
            response = client.get(f"/reports/{name}", headers=headers)
            samples.append((perf_counter() - start) * 1_000)
            if response.status_code != 200:
                raise RuntimeError(f"{name} report returned HTTP {response.status_code}")
        digest = hashlib.sha256(response.data).hexdigest()[:12]
        print(f"{name}: median {median(samples):.3f} ms over {iterations} requests, response {digest}")


def profile(mode, workload):
    if mode == "cpu":
        with cProfile.Profile() as profiler:
            workload()
        pstats.Stats(profiler).strip_dirs().sort_stats("cumulative").print_stats(25)
    elif mode == "line":
        from line_profiler import LineProfiler

        profiler = LineProfiler(*FUNCTIONS)
        profiler.runcall(workload)
        profiler.print_stats()
    elif mode == "memory":
        from memory_profiler import LineProfiler, show_results

        profiler = LineProfiler()
        for function in FUNCTIONS:
            profiler.add_function(function)
        profiler(workload)()
        show_results(profiler)
    else:
        workload()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=50_000)
    parser.add_argument("--iterations", type=int, default=10)
    parser.add_argument("--profile", choices=("cpu", "line", "memory"))
    args = parser.parse_args()
    if args.rows < 1 or args.iterations < 1:
        parser.error("rows and iterations must be positive")

    sources = sample_sources(args.rows)
    print(f"{args.rows:,} synthetic rows per source, upstream requests stubbed")
    with (
        app.app_context(),
        patch.dict(os.environ, {"JWT_SECRET": secrets.token_urlsafe(48)}),
        patch.dict(app.config, {"TESTING": True}),
        patch("services.reports.routes.request_json", side_effect=lambda service, *_args, **_kwargs: sources[service]),
    ):
        db = g.db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        schema = PROJECT_ROOT / "database" / "schema.sql"
        db.executescript(schema.read_text(encoding="utf-8"))
        db.execute("""INSERT INTO users (id, full_name, username, email, password_hash, role)
                      VALUES (1, 'Report Auditor', 'profile', 'profile@example.test', 'unused', 'AUDITOR')""")
        headers = {"Authorization": f"Bearer {create_access_token(1)}"}
        client = app.test_client()
        profile(args.profile, lambda: measure(client, headers, args.iterations))


if __name__ == "__main__":
    main()
