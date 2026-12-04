"""Repeatable profiling workload for the Vulnerability Management service.

Author: Elias Ghanem (Service 7, Sprint II).

Run from the repository root (or "make profile LABEL=before|after|compare"):
    python -m services.vulnerabilities.profiling.profile_vulnerabilities before
    python -m services.vulnerabilities.profiling.profile_vulnerabilities after

The workload runs the real Flask routes through the Flask test client against
a temporary SQLite database seeded with a fixed random seed. It never opens
the team's database/security_incidents.db file. Each run writes:

- <label>_cprofile.txt   cProfile, top functions by cumulative time
- <label>_line.txt       line_profiler output for selected functions
- <label>_memory.txt     memory_profiler peak usage and line-by-line memory
- <label>_timing.txt     wall-clock time of each workload operation
"""

import cProfile
import io
import os
import pstats
import random
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path

from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryLineProfiler
from memory_profiler import memory_usage, show_results

from shared import auth, database
from shared.config import PROJECT_ROOT

RESULTS = Path(__file__).resolve().parent / "results"
SEED = 435
VULNERABILITIES = 5000
ASSETS = 50
LIST_CALLS = 10
SINGLE_READS = 200
CREATES = 200
UPDATES = 200
REPEATS = 5


def seed_database(path):
    """Create the real schema and a fixed data set in a temporary file."""
    rng = random.Random(SEED)
    db = sqlite3.connect(path)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript((PROJECT_ROOT / "database" / "schema.sql").read_text(encoding="utf-8"))
    for role in ("ADMIN", "ANALYST", "AUDITOR", "EMPLOYEE"):
        name = f"profile_{role.lower()}"
        db.execute(
            """INSERT INTO users (full_name, username, email, password_hash, role, account_status)
               VALUES (?, ?, ?, 'unused-hash', ?, 'Active')""",
            (name, name, f"{name}@example.test", role),
        )
    db.executemany(
        "INSERT INTO assets (name, asset_type, owner_id, criticality) VALUES (?, 'Server', 1, 'High')",
        [(f"profile-asset-{i:03d}",) for i in range(1, ASSETS + 1)],
    )
    bands = (("Low", 0.1, 3.9), ("Medium", 4.0, 6.9), ("High", 7.0, 8.9), ("Critical", 9.0, 10.0))
    statuses = ("Open", "Under Investigation", "In Progress", "Resolved", "Closed")
    rows = []
    for i in range(1, VULNERABILITIES + 1):
        severity, low, high = rng.choice(bands)
        score = round(rng.uniform(low, high), 1)
        rows.append((
            f"Profiling vulnerability {i}", "Seeded record used only for profiling.",
            f"CVE-{rng.randint(2015, 2026)}-{rng.randint(1000, 99999)}", score, severity,
            rng.randint(1, ASSETS), "Scanner", rng.choice(statuses),
        ))
    db.executemany(
        """INSERT INTO vulnerabilities
           (title, description, cve_identifier, cvss_score, severity,
            affected_asset_id, discovery_source, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        rows,
    )
    db.commit()
    db.close()


def build_client(path):
    """Return a test client and admin headers for the real Service 7 routes."""
    from services.vulnerabilities.app import app

    os.environ["JWT_SECRET"] = "profiling-only-secret-" + "x" * 40
    database.database_path = lambda: Path(path)
    app.config["TESTING"] = True
    headers = {"Authorization": f"Bearer {auth.create_access_token(1)}"}
    return app.test_client(), headers


def workload(client, headers):
    """Run one pass of the fixed workload and return per-operation timings."""
    rng = random.Random(SEED)
    timings = {}

    def timed(name, call):
        start = time.perf_counter()
        response = call()
        timings[name] = timings.get(name, 0.0) + (time.perf_counter() - start)
        if response.status_code >= 500:
            raise RuntimeError(f"{name} failed with {response.status_code}")
        return response

    for _ in range(LIST_CALLS):
        timed("list_all", lambda: client.get("/vulnerabilities", headers=headers))
        timed("search_severity_status", lambda: client.get(
            "/vulnerabilities/search?severity=Critical&status=Open", headers=headers))
        timed("search_cve_partial", lambda: client.get(
            "/vulnerabilities/search?cve_identifier=CVE-2024", headers=headers))
        timed("search_asset", lambda: client.get(
            "/vulnerabilities/search?affected_asset_id=7", headers=headers))
    for _ in range(SINGLE_READS):
        vid = rng.randint(1, VULNERABILITIES)
        timed("get_by_id", lambda: client.get(f"/vulnerabilities/{vid}", headers=headers))
    created = []
    for _ in range(CREATES):
        body = {
            "title": "Workload vulnerability", "description": "Created by the profiling workload.",
            "cve_identifier": f"CVE-2026-{rng.randint(100000, 999999)}", "cvss_score": 7.5,
            "severity": "High", "affected_asset_id": rng.randint(1, ASSETS),
            "discovery_source": "Profiler",
        }
        response = timed("create", lambda: client.post("/vulnerabilities", json=body, headers=headers))
        if response.status_code == 201:
            created.append(response.get_json()["vulnerability"]["id"])
    for vid in created[:UPDATES]:
        timed("update", lambda: client.put(
            f"/vulnerabilities/{vid}", json={"status": "Under Investigation"}, headers=headers))
    for vid in created:
        timed("delete", lambda: client.delete(f"/vulnerabilities/{vid}", headers=headers))
    return timings


def run_cpu(client, headers, label):
    profiler = cProfile.Profile()
    profiler.enable()
    workload(client, headers)
    profiler.disable()
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out).strip_dirs()
    stats.sort_stats("cumulative").print_stats(30)
    stats.sort_stats("tottime").print_stats(15)
    (RESULTS / f"{label}_cprofile.txt").write_text(out.getvalue(), encoding="utf-8")


def run_line(client, headers, label):
    import services.vulnerabilities.routes as routes

    profiler = LineProfiler()
    for function in (routes.list_vulnerabilities, routes.search_vulnerabilities,
                     routes.create_vulnerability):
        profiler.add_function(function.__wrapped__)
    for function in (routes.insert_vulnerability, routes._vulnerability):
        profiler.add_function(function)
    profiler.enable_by_count()
    workload(client, headers)
    profiler.disable_by_count()
    out = io.StringIO()
    profiler.print_stats(stream=out, output_unit=1e-3)
    (RESULTS / f"{label}_line.txt").write_text(out.getvalue(), encoding="utf-8")


def run_memory(client, headers, label):
    import services.vulnerabilities.routes as routes

    samples = memory_usage((workload, (client, headers)), interval=0.01, include_children=False)
    tracker = MemoryLineProfiler(backend="psutil")
    tracker.add_function(routes.list_vulnerabilities.__wrapped__)
    tracker.enable_by_count()
    client.get("/vulnerabilities", headers=headers)
    tracker.disable_by_count()
    out = io.StringIO()
    out.write(f"Workload memory: start {samples[0]:.2f} MiB, peak {max(samples):.2f} MiB, "
              f"increase {max(samples) - samples[0]:.2f} MiB over {len(samples)} samples\n\n")
    show_results(tracker, stream=out, precision=2)
    (RESULTS / f"{label}_memory.txt").write_text(out.getvalue(), encoding="utf-8")


def run_timing(client, headers, label):
    runs = [workload(client, headers) for _ in range(REPEATS)]
    lines = [
        f"Workload: {VULNERABILITIES} seeded vulnerabilities, {ASSETS} assets, "
        f"{SINGLE_READS} reads by id, {CREATES} creates, {UPDATES} updates, {CREATES} deletes, "
        f"{LIST_CALLS} x (list + 3 searches); {REPEATS} repetitions (median reported).",
        f"Python {sys.version.split()[0]} on {sys.platform}",
        "",
        f"{'operation':<24}{'median total (ms)':>20}",
    ]
    total = 0.0
    for name in runs[0]:
        median = statistics.median(run[name] for run in runs) * 1000
        total += median
        lines.append(f"{name:<24}{median:>20.2f}")
    lines.append(f"{'TOTAL':<24}{total:>20.2f}")
    (RESULTS / f"{label}_timing.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


def compare():
    """Write before/after timing medians side by side with the change in percent."""
    def read(label):
        rows = (RESULTS / f"{label}_timing.txt").read_text(encoding="utf-8").splitlines()[4:]
        return {line.split()[0]: float(line.split()[-1]) for line in rows if line.strip()}

    before, after = read("before"), read("after")
    lines = [f"{'operation':<24}{'before (ms)':>14}{'after (ms)':>14}{'change':>10}"]
    for name, old in before.items():
        new = after[name]
        lines.append(f"{name:<24}{old:>14.2f}{new:>14.2f}{(new - old) / old * 100:>+9.1f}%")
    (RESULTS / "comparison.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "run"
    if label == "compare":
        compare()
        return
    RESULTS.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "profiling.db"
        seed_database(path)
        client, headers = build_client(path)
        workload(client, headers)  # warm-up pass, not measured
        run_cpu(client, headers, label)
        run_line(client, headers, label)
        run_memory(client, headers, label)
        run_timing(client, headers, label)
    print(f"Profiling results written to {RESULTS}")


if __name__ == "__main__":
    main()
