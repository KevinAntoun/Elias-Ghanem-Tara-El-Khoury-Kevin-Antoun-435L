"""PyBuilder configuration for the Notification and Alert Management service (Service 8).

Author: Elias Ghanem.

Run from this directory:  pyb            (clean, run tests, package)
                          pyb clean      (remove target/)

The service imports the team's shared/ package and database schema, so the
build stages exactly the files the service needs (services/notifications,
shared and database) into target/staging before PyBuilder packages them.
Unit tests are the service's pytest suites, run from the repository root.
"""

import shutil
import subprocess
import sys
from pathlib import Path

from pybuilder.core import Author, before, init, task, use_plugin
from pybuilder.errors import BuildFailedException

use_plugin("python.core")
use_plugin("python.distutils")

SERVICE_DIR = Path(__file__).resolve().parent
ROOT = SERVICE_DIR.parents[1]
STAGING = SERVICE_DIR / "target" / "staging"
TESTS = [
    "tests/test_notifications_api.py",
    "tests/test_notifications_unit.py",
    "tests/test_notifications_status_codes.py",
    "tests/test_notification_integration.py",
]

name = "notification-alert-service"
version = "2.0.0"
summary = "Notification and Alert Management API of the Security Incident Detection and Response system"
description = "Flask service (port 5008) that delivers security notifications and tracks whether they were read."
authors = [Author("Elias Ghanem", "")]
license = "Academic use (AUB EECE 435L)"
url = "https://github.com/KevinAntoun/Elias-Ghanem-Tara-El-Khoury-Kevin-Antoun-435L"
default_task = ["clean", "publish"]


@init
def initialize(project):
    project.set_property("dir_source_main_python", "target/staging")
    project.set_property("dir_source_main_scripts", "target/no-scripts")
    project.set_property("distutils_readme_file", None)
    project.include_file("database", "schema.sql")
    for requirement in (SERVICE_DIR / "requirements.txt").read_text().splitlines():
        if requirement.strip():
            project.depends_on(requirement.strip())
    project.build_depends_on("pytest")


@before("prepare", only_once=True)
def stage_sources(logger):
    """Copy only the service and the shared code it imports into target/staging."""
    if STAGING.exists():
        shutil.rmtree(STAGING)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", ".*", "*.db")
    package = STAGING / "services" / "notifications"
    package.mkdir(parents=True)
    shutil.copy(ROOT / "services" / "__init__.py", STAGING / "services" / "__init__.py")
    for module in ("__init__.py", "app.py", "routes.py", "rate_limit.py"):
        shutil.copy(SERVICE_DIR / module, package / module)
    shutil.copytree(ROOT / "shared", STAGING / "shared", ignore=ignore)
    shutil.copytree(ROOT / "database", STAGING / "database", ignore=ignore)
    (SERVICE_DIR / "target" / "no-scripts").mkdir(exist_ok=True)
    logger.info("Staged service sources in %s", STAGING)


@task("run_unit_tests", description="Run the Service 8 pytest suites")
def run_unit_tests(logger):
    """Run the service's pytest suites against isolated test databases."""
    command = [sys.executable, "-m", "pytest", "-q", *TESTS]
    logger.info("Running: %s (in %s)", " ".join(command), ROOT)
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    for line in result.stdout.strip().splitlines()[-5:]:
        logger.info(line)
    if result.returncode != 0:
        logger.error(result.stdout + result.stderr)
        raise BuildFailedException("Service 8 tests failed")
