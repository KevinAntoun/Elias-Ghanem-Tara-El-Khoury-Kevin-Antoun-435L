"""R5 local-only Postman demonstration. Never use as a production launcher."""
import os
import secrets
import sqlite3
import tempfile
from pathlib import Path
from threading import Thread

from flask import request
from werkzeug.serving import make_server

from scripts.profile_tara import seed_database


def inject_demo_failures(routes):
    original_get_db = routes.get_db

    def demo_get_db():
        failure = request.headers.get("X-R5-Failure")
        if failure == "internal":
            raise sqlite3.DatabaseError("Synthetic confidential details")
        if failure == "unavailable":
            raise sqlite3.OperationalError("Synthetic confidential details")
        return original_get_db()

    routes.get_db = demo_get_db


def main():
    with tempfile.TemporaryDirectory(prefix="r5-demo-") as directory:
        path = Path(directory) / "demo.db"
        os.environ["DATABASE_PATH"] = str(path)
        os.environ["JWT_SECRET"] = secrets.token_hex(32)
        seed_database(path)

        from services.users.app import app as users_app
        from services.assets.app import app as assets_app
        from services.incidents.app import app as incidents_app
        from services.users import routes as users_routes
        from services.assets import routes as assets_routes
        from services.incidents import routes as incidents_routes

        services = [
            ("Users", users_app, users_routes, 5101),
            ("Assets", assets_app, assets_routes, 5102),
            ("Incidents", incidents_app, incidents_routes, 5103),
        ]
        servers = []
        threads = []
        try:
            for name, app, routes, port in services:
                app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=False)
                inject_demo_failures(routes)
                server = make_server("127.0.0.1", port, app, threaded=True)
                servers.append(server)
            for server in servers:
                thread = Thread(target=server.serve_forever, daemon=True)
                thread.start()
                threads.append(thread)
            print("R5 POSTMAN DEMO - LOOPBACK ONLY", flush=True)
            print("Temporary seeded database; Docker data is untouched.", flush=True)
            print("Synthetic 500/503 failures are enabled only in this launcher.", flush=True)
            for name, _, _, port in services:
                print(f"{name}: http://127.0.0.1:{port}", flush=True)
            print("Press Ctrl+C to stop.", flush=True)
            while True:
                threads[0].join(timeout=0.5)
        except KeyboardInterrupt:
            print("Stopping local demonstration.", flush=True)
        finally:
            for server, thread in zip(servers, threads):
                server.shutdown()
                thread.join()
            for server in servers:
                server.server_close()


if __name__ == "__main__":
    main()
