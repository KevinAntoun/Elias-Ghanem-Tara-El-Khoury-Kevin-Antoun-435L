"""Repeatable profiling workload for the Notification and Alert service.

Author: Elias Ghanem (Service 8, Sprint II).

Run from the repository root (or "make profile LABEL=before|after|compare"):
    python -m services.notifications.profiling.profile_notifications before
    python -m services.notifications.profiling.profile_notifications after
    python -m services.notifications.profiling.profile_notifications compare

The workload runs the real Flask routes through the Flask test client against
a temporary SQLite database seeded with a fixed random seed. It never opens
the team's database/security_incidents.db file. Each run writes:

- <label>_cprofile.txt   cProfile, top functions by cumulative time
- <label>_line.txt       line_profiler output for selected functions
- <label>_memory.txt     memory_profiler peak usage and line-by-line memory
- <label>_timing.txt     wall-clock time of each workload operation
"""

import cProfile
import inspect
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
NOTIFICATIONS = 20000
USERS = 50
HISTORY_CALLS = 20
SEARCH_CALLS = 10
SINGLE_READS = 200
CREATES = 200
REPEATS = 5
TYPES = ("Incident Assignment", "Security Alert", "System Notification", "Threat Alert", "Vulnerability Alert")
SEVERITIES = ("Low", "Medium", "High", "Critical")


def seed_database(path):
    """Create the real schema and a fixed data set in a temporary file."""
    rng = random.Random(SEED)
    db = sqlite3.connect(path)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript((PROJECT_ROOT / "database" / "schema.sql").read_text(encoding="utf-8"))
    roles = ["ADMIN", "ANALYST", "AUDITOR"] + ["EMPLOYEE"] * (USERS - 3)
    for i, role in enumerate(roles, start=1):
        db.execute(
            """INSERT INTO users (full_name, username, email, password_hash, role, account_status)
               VALUES (?, ?, ?, 'unused-hash', ?, 'Active')""",
            (f"user {i}", f"profile_user_{i}", f"user{i}@example.test", role),
        )
    db.executemany(
        """INSERT INTO notifications (user_id, title, message, notification_type, severity, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        [(rng.randint(1, USERS), f"Seeded notification {i}", "Seeded record used only for profiling.",
          rng.choice(TYPES), rng.choice(SEVERITIES), rng.choice(("Unread", "Read")),
          f"2026-{rng.randint(1, 11):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:00:00.000Z")
         for i in range(1, NOTIFICATIONS + 1)],
    )
    db.commit()
    db.close()


def build_client(path):
    """Return a test client and admin/analyst headers for the real Service 8 app."""
    from services.notifications.app import app

    os.environ["JWT_SECRET"] = "profiling-only-secret-" + "x" * 40
    # The workload sends more requests than the default per-minute limits.
    os.environ["NOTIFICATIONS_RATE_LIMIT_CREATE"] = "100000/60"
    os.environ["NOTIFICATIONS_RATE_LIMIT_SEARCH"] = "100000/60"
    database.database_path = lambda: Path(path)
    app.config["TESTING"] = True
    return app.test_client(), {
        "admin": {"Authorization": f"Bearer {auth.create_access_token(1)}"},
        "analyst": {"Authorization": f"Bearer {auth.create_access_token(2)}"},
    }


def workload(client, headers):
    """Run one pass of the fixed workload and return per-operation timings."""
    rng = random.Random(SEED)
    admin, analyst = headers["admin"], headers["analyst"]
    timings = {}

    def timed(name, call):
        start = time.perf_counter()
        response = call()
        timings[name] = timings.get(name, 0.0) + (time.perf_counter() - start)
        if response.status_code >= 500:
            raise RuntimeError(f"{name} failed with {response.status_code}")
        return response

    for _ in range(HISTORY_CALLS):
        uid = rng.randint(1, USERS)
        timed("user_history", lambda: client.get(f"/notifications/user/{uid}", headers=admin))
    for _ in range(SEARCH_CALLS):
        timed("search_admin", lambda: client.get(
            "/notifications/search?severity=Critical&status=Unread", headers=admin))
        timed("search_analyst_own", lambda: client.get(
            "/notifications/search?notification_type=Security%20Alert", headers=analyst))
    for _ in range(SINGLE_READS):
        nid = rng.randint(1, NOTIFICATIONS)
        timed("get_by_id", lambda: client.get(f"/notifications/{nid}", headers=admin))
    created = []
    for _ in range(CREATES):
        body = {"user_id": rng.randint(1, USERS), "title": "Workload alert",
                "message": "Created by the profiling workload.",
                "notification_type": rng.choice(TYPES), "severity": rng.choice(SEVERITIES)}
        response = timed("create", lambda: client.post("/notifications", json=body, headers=admin))
        created.append((response.get_json()["notification"]["id"], body["user_id"]))
    for nid, _uid in created:
        timed("mark_read", lambda: client.put(f"/notifications/{nid}/read", headers=admin))
    for nid, _uid in created:
        timed("delete", lambda: client.delete(f"/notifications/{nid}", headers=admin))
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
    import services.notifications.routes as routes

    profiler = LineProfiler()
    for function in (routes.list_user_notifications, routes.search_notifications,
                     routes.mark_notification_read):
        profiler.add_function(inspect.unwrap(function))
    for function in (routes.insert_notification, routes._notification):
        profiler.add_function(function)
    profiler.enable_by_count()
    workload(client, headers)
    profiler.disable_by_count()
    out = io.StringIO()
    profiler.print_stats(stream=out, output_unit=1e-3)
    (RESULTS / f"{label}_line.txt").write_text(out.getvalue(), encoding="utf-8")


def run_memory(client, headers, label):
    import services.notifications.routes as routes

    samples = memory_usage((workload, (client, headers)), interval=0.01, include_children=False)
    tracker = MemoryLineProfiler(backend="psutil")
    tracker.add_function(inspect.unwrap(routes.search_notifications))
    tracker.enable_by_count()
    client.get("/notifications/search?status=Unread", headers=headers["admin"])
    tracker.disable_by_count()
    out = io.StringIO()
    out.write(f"Workload memory: start {samples[0]:.2f} MiB, peak {max(samples):.2f} MiB, "
              f"increase {max(samples) - samples[0]:.2f} MiB over {len(samples)} samples\n\n")
    show_results(tracker, stream=out, precision=2)
    (RESULTS / f"{label}_memory.txt").write_text(out.getvalue(), encoding="utf-8")


def run_timing(client, headers, label):
    runs = [workload(client, headers) for _ in range(REPEATS)]
    lines = [
        f"Workload: {NOTIFICATIONS} seeded notifications for {USERS} users, {HISTORY_CALLS} user histories, "
        f"{SEARCH_CALLS} x 2 searches, {SINGLE_READS} reads by id, {CREATES} creates, marks as read "
        f"and deletes; {REPEATS} repetitions (median reported).",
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
