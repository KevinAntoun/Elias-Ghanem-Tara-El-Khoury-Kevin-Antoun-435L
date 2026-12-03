"""Repeatable profiling workload for the Playbook and Response service.

Author: Elias Ghanem (Service 9, Sprint II).

Run from the repository root (or "make profile LABEL=before|after|compare"):
    python -m services.playbooks.profiling.profile_playbooks before
    python -m services.playbooks.profiling.profile_playbooks after
    python -m services.playbooks.profiling.profile_playbooks compare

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
PLAYBOOKS = 2000
STEPS = 8
LIST_CALLS = 10
SINGLE_READS = 200
CREATES = 100
REPEATS = 5
CATEGORIES = ("Malware", "Phishing", "Data Leakage", "Unauthorized Access", "DDoS")
SEVERITIES = ("Low", "Medium", "High", "Critical")


def seed_database(path):
    """Create the real schema and a fixed data set in a temporary file."""
    rng = random.Random(SEED)
    db = sqlite3.connect(path)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript((PROJECT_ROOT / "database" / "schema.sql").read_text(encoding="utf-8"))
    for i, role in enumerate(("ADMIN", "ANALYST", "AUDITOR"), start=1):
        db.execute(
            """INSERT INTO users (full_name, username, email, password_hash, role, account_status)
               VALUES (?, ?, ?, 'unused-hash', ?, 'Active')""",
            (f"user {i}", f"profile_user_{i}", f"user{i}@example.test", role),
        )
    db.executemany(
        "INSERT INTO playbooks (name, description, incident_category, severity, created_by) VALUES (?, ?, ?, ?, 1)",
        [(f"Seeded playbook {i}", "Seeded record used only for profiling.", rng.choice(CATEGORIES),
          rng.choice(SEVERITIES)) for i in range(1, PLAYBOOKS + 1)],
    )
    actions = []
    for playbook_id in range(1, PLAYBOOKS + 1):
        done = rng.randint(0, STEPS)
        for step in range(1, STEPS + 1):
            actions.append((playbook_id, f"Seeded step {step}", step,
                            "Completed" if step <= done else "Pending", rng.choice((None, 1, 2))))
    db.executemany(
        "INSERT INTO response_actions (playbook_id, description, step_number, status, assigned_user_id) "
        "VALUES (?, ?, ?, ?, ?)",
        actions,
    )
    db.commit()
    db.close()


def build_client(path):
    """Return a test client and admin headers for the real Service 9 app."""
    from services.playbooks.app import app

    os.environ["JWT_SECRET"] = "profiling-only-secret-" + "x" * 40
    database.database_path = lambda: Path(path)
    app.config["TESTING"] = True
    return app.test_client(), {"Authorization": f"Bearer {auth.create_access_token(1)}"}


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
        timed("list_playbooks", lambda: client.get("/playbooks", headers=headers))
    for _ in range(SINGLE_READS):
        pid = rng.randint(1, PLAYBOOKS)
        timed("get_playbook", lambda: client.get(f"/playbooks/{pid}", headers=headers))
    created = []
    for i in range(CREATES):
        body = {"name": f"Workload playbook {rng.random()}", "description": "Created by the profiling workload.",
                "incident_category": rng.choice(CATEGORIES), "severity": rng.choice(SEVERITIES),
                "actions": [{"description": "Isolate", "step_number": 1, "assigned_user_id": 2},
                            {"description": "Eradicate", "step_number": 2}]}
        response = timed("create_playbook", lambda: client.post("/playbooks", json=body, headers=headers))
        playbook = response.get_json()["playbook"]
        created.append((playbook["id"], [action["id"] for action in playbook["actions"]]))
    for playbook_id, _actions in created:
        response = timed("add_action", lambda: client.post(
            f"/playbooks/{playbook_id}/actions", json={"description": "Recover", "step_number": 3},
            headers=headers))
        _actions.append(response.get_json()["action"]["id"])
    for _playbook_id, action_ids in created:
        for status in ("In Progress", "Completed"):
            timed("update_status", lambda: client.put(
                f"/actions/{action_ids[0]}/status", json={"status": status}, headers=headers))
    for playbook_id, _actions in created:
        timed("delete_playbook", lambda: client.delete(f"/playbooks/{playbook_id}", headers=headers))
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
    import services.playbooks.routes as routes

    profiler = LineProfiler()
    for function in (routes.list_playbooks, routes.update_action_status, routes.delete_playbook):
        profiler.add_function(inspect.unwrap(function))
    for function in (routes._playbook_with_actions, routes.insert_playbook, routes.apply_status_rules,
                     routes._playbook, routes._action):
        profiler.add_function(function)
    profiler.enable_by_count()
    workload(client, headers)
    profiler.disable_by_count()
    out = io.StringIO()
    profiler.print_stats(stream=out, output_unit=1e-3)
    (RESULTS / f"{label}_line.txt").write_text(out.getvalue(), encoding="utf-8")


def run_memory(client, headers, label):
    import services.playbooks.routes as routes

    samples = memory_usage((workload, (client, headers)), interval=0.01, include_children=False)
    tracker = MemoryLineProfiler(backend="psutil")
    tracker.add_function(inspect.unwrap(routes.list_playbooks))
    tracker.enable_by_count()
    client.get("/playbooks", headers=headers)
    tracker.disable_by_count()
    out = io.StringIO()
    out.write(f"Workload memory: start {samples[0]:.2f} MiB, peak {max(samples):.2f} MiB, "
              f"increase {max(samples) - samples[0]:.2f} MiB over {len(samples)} samples\n\n")
    show_results(tracker, stream=out, precision=2)
    (RESULTS / f"{label}_memory.txt").write_text(out.getvalue(), encoding="utf-8")


def run_timing(client, headers, label):
    runs = [workload(client, headers) for _ in range(REPEATS)]
    lines = [
        f"Workload: {PLAYBOOKS} seeded playbooks with {STEPS} actions each, {LIST_CALLS} lists, "
        f"{SINGLE_READS} reads by id, {CREATES} creates (2 actions), {CREATES} added actions, "
        f"{CREATES * 2} status updates, {CREATES} deletes; {REPEATS} repetitions (median reported).",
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
