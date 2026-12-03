"""Database Indexing enhancement evidence for Service 7 (Elias Ghanem).

Run from the repository root:
    python -m services.vulnerabilities.profiling.index_benchmark

Seeds a temporary SQLite database (never the team's database file) with
ROWS vulnerabilities, then runs the queries that Service 7 executes, first
without the vulnerability indexes and then with them. For each query it
records SQLite's EXPLAIN QUERY PLAN and the median time of RUNS executions.
Output: profiling/results/index_benchmark.txt
"""

import random
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path

from services.vulnerabilities.routes import SELECT_SQL
from shared.config import PROJECT_ROOT

RESULTS = Path(__file__).resolve().parent / "results"
ROWS = 50000
ASSETS = 200
RUNS = 200
INDEXES = (
    "idx_vulnerabilities_cve_asset",
    "idx_vulnerabilities_asset",
    "idx_vulnerabilities_severity_status",
)
QUERIES = {
    "duplicate check on create (cve + asset)": (
        "SELECT 1 FROM vulnerabilities WHERE cve_identifier = ? AND affected_asset_id = ? "
        "AND status != 'Closed'", ("CVE-2024-3094", 17)),
    "search by severity and status": (
        SELECT_SQL + " WHERE v.severity = ? AND v.status = ? ORDER BY v.id DESC", ("Critical", "Open")),
    "search by affected asset": (
        SELECT_SQL + " WHERE v.affected_asset_id = ? ORDER BY v.id DESC", (17,)),
    # Kept as a control: status alone matches about 20% of rows, so an index
    # on status was measured to bring no benefit and is not created.
    "search by status (no index, control)": (
        SELECT_SQL + " WHERE v.status = ? ORDER BY v.id DESC", ("Resolved",)),
}


def seed(path):
    rng = random.Random(435)
    db = sqlite3.connect(path)
    db.executescript((PROJECT_ROOT / "database" / "schema.sql").read_text(encoding="utf-8"))
    db.execute("INSERT INTO users (full_name, username, email, password_hash, role) "
               "VALUES ('Bench', 'bench', 'bench@example.test', 'x', 'ADMIN')")
    db.executemany("INSERT INTO assets (name, asset_type, owner_id, criticality) VALUES (?, 'Server', 1, 'High')",
                   [(f"asset-{i}",) for i in range(ASSETS)])
    severities = ("Low", "Medium", "High", "Critical")
    statuses = ("Open", "Under Investigation", "In Progress", "Resolved", "Closed")
    db.executemany(
        "INSERT INTO vulnerabilities (title, description, cve_identifier, cvss_score, severity, "
        "affected_asset_id, discovery_source, status) VALUES ('t', 'd', ?, 5.0, ?, ?, 'Scanner', ?)",
        [(f"CVE-{rng.randint(2015, 2026)}-{rng.randint(1000, 99999)}", rng.choice(severities),
          rng.randint(1, ASSETS), rng.choice(statuses)) for _ in range(ROWS)],
    )
    db.commit()
    return db


def measure(db):
    results = {}
    for name, (sql, params) in QUERIES.items():
        plan = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + sql, params)]
        times = []
        for _ in range(RUNS):
            start = time.perf_counter()
            db.execute(sql, params).fetchall()
            times.append(time.perf_counter() - start)
        results[name] = (plan, statistics.median(times) * 1000)
    return results


def main():
    RESULTS.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        db = seed(Path(folder) / "bench.db")
        for index in INDEXES:
            db.execute(f"DROP INDEX {index}")
        db.execute("ANALYZE")
        without = measure(db)
        db.executescript((PROJECT_ROOT / "database" / "schema.sql").read_text(encoding="utf-8"))
        db.execute("ANALYZE")
        with_indexes = measure(db)
        db.close()

    lines = [f"Workload: {ROWS} vulnerabilities on {ASSETS} assets; median of {RUNS} runs per query.", ""]
    for name in QUERIES:
        plan_before, ms_before = without[name]
        plan_after, ms_after = with_indexes[name]
        lines += [
            f"== {name}",
            "   without indexes: " + " | ".join(plan_before),
            "   with indexes:    " + " | ".join(plan_after),
            f"   median time: {ms_before:.3f} ms -> {ms_after:.3f} ms (speed-up x{ms_before / ms_after:.2f})",
            "",
        ]
    text = "\n".join(lines)
    (RESULTS / "index_benchmark.txt").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
