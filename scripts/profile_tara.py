"""Sprint II: reproducible, isolated profiling for Users, Assets and Incidents.

Run from the repository root: python -m scripts.profile_tara before
Repeat after optimization: python -m scripts.profile_tara after
"""
import cProfile
import inspect
import os
import pstats
import secrets
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from statistics import median

from line_profiler import LineProfiler
from memory_profiler import memory_usage
from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
REPETITIONS = 10


def seed_database(path):
    from database.init_db import initialize_db

    initialize_db(path)
    password_hash = generate_password_hash("BenchmarkPass123")

    with sqlite3.connect(path) as db:
        db.execute("PRAGMA foreign_keys = ON")
        db.executemany(
            """INSERT INTO users
            (id, full_name, username, email, password_hash,
             department, role, account_status)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'Active')""",
            [
                (i, f"Benchmark User {i}", f"user{i}",
                 f"user{i}@example.test", password_hash, "IT",
                 "ADMIN" if i == 1 else "ANALYST" if i == 2 else "EMPLOYEE")
                for i in range(1, 1004)
            ],
        )
        db.executemany(
            """INSERT INTO assets
            (id, name, asset_type, owner_id, criticality, status)
            VALUES (?, ?, ?, ?, ?, 'Active')""",
            [
                (i, f"Benchmark Server {i}", "Server", 3,
                 "High" if i % 20 == 0 else "Low")
                for i in range(1, 1001)
            ],
        )
        db.executemany(
            """INSERT INTO incidents
            (id, title, description, category, severity, reporter_id,
             affected_asset_id, assigned_analyst_id, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open')""",
            [
                (i, f"Benchmark Incident {i}", "Benchmark investigation",
                 "Malware", "High", 3, (i - 1) % 1000 + 1, 2)
                for i in range(1, 2001)
            ],
        )
        db.executemany(
            """INSERT INTO investigation_notes
            (incident_id, analyst_id, content) VALUES (?, ?, ?)""",
            [((i - 1) % 2000 + 1, 2, f"Note {i}")
             for i in range(1, 6001)],
        )


def profile_service(name, app, paths, rules, headers, output):
    app.config.update(TESTING=True)
    client = app.test_client()

    def workload():
        for _ in range(REPETITIONS):
            for path in paths:
                response = client.get(path, headers=headers)
                assert response.status_code == 200, (
                    name, path, response.status_code, response.get_json()
                )

    # Warm up and measure uninstrumented requests.
    workload()
    elapsed_times, cpu_times = [], []
    for _ in range(3):
        start = time.perf_counter()
        cpu_start = time.process_time()
        workload()
        elapsed_times.append(time.perf_counter() - start)
        cpu_times.append(time.process_time() - cpu_start)

    # Function-level profiling.
    profiler = cProfile.Profile()
    profiler.runcall(workload)
    profiler.dump_stats(str(output / f"{name}_cpu.prof"))
    with (output / f"{name}_cpu.txt").open("w", encoding="utf-8") as report:
        pstats.Stats(profiler, stream=report).sort_stats("cumulative").print_stats(30)

    # Line-level profiling of the selected route implementations.
    line_profiler = LineProfiler()
    for rule in app.url_map.iter_rules():
        if rule.rule in rules and "GET" in rule.methods:
            line_profiler.add_function(inspect.unwrap(app.view_functions[rule.endpoint]))
    line_profiler.runcall(workload)
    with (output / f"{name}_line.txt").open("w", encoding="utf-8") as report:
        line_profiler.print_stats(stream=report)

    # Sample process RSS memory separately from timing measurements.
    samples = memory_usage((workload, (), {}), interval=0.02, max_iterations=1)
    summary = (
        f"\nSERVICE: {name.upper()}\n"
        f"Requests per workload: {REPETITIONS * len(paths)}\n"
        f"Median elapsed time: {median(elapsed_times):.6f} seconds\n"
        f"Median CPU time: {median(cpu_times):.6f} seconds\n"
        f"Initial memory: {samples[0]:.3f} MiB\n"
        f"Peak memory: {max(samples):.3f} MiB\n"
        f"Memory increase: {max(samples) - samples[0]:.3f} MiB\n"
        "All HTTP requests successful.\n"
    )
    print(summary)
    (output / f"{name}_memory.txt").write_text(summary, encoding="utf-8")
    return summary


def main():
    stage = sys.argv[1] if len(sys.argv) > 1 else "before"
    if stage not in {"before", "after"}:
        raise ValueError("Use before or after.")
    output = ROOT / "target" / "r4" / stage
    output.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "profiling.db"
        os.environ["DATABASE_PATH"] = str(path)
        os.environ["JWT_SECRET"] = secrets.token_hex(32)
        seed_database(path)

        from shared.auth import create_access_token
        from services.users.app import app as users_app
        from services.assets.app import app as assets_app
        from services.incidents.app import app as incidents_app

        headers = {"Authorization": f"Bearer {create_access_token(1)}"}
        print(f"PROFILING STAGE: {stage.upper()}")
        print("Database: temporary and isolated")
        print("Users: 1003\nAssets: 1000\nIncidents: 2000\nInvestigation notes: 6000")

        summaries = [
            profile_service("users", users_app, ["/users"], ["/users"], headers, output),
            profile_service("assets", assets_app, ["/assets/search?criticality=High"],
                            ["/assets/search"], headers, output),
            profile_service("incidents", incidents_app, ["/incidents", "/incidents/1"],
                            ["/incidents", "/incidents/<int:incident_id>"], headers, output),
        ]
        (output / "summary.txt").write_text("\n".join(summaries), encoding="utf-8")
    print(f"Reports saved to: {output}")


if __name__ == "__main__":
    main()
