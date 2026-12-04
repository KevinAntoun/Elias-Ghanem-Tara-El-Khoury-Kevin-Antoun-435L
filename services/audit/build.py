"""PyBuilder tasks for the Security Audit Logging service."""

import subprocess
import sys
from pathlib import Path

from pybuilder.core import depends, init, task


name = "eece435l-security-audit-logging"
version = "2.0.0"
summary = "Security Audit Logging service for the EECE 435L incident response backend"
default_task = "test_service"

SERVICE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SERVICE_DIR.parents[1]


@init
def configure(project):
    for requirement in (SERVICE_DIR / "requirements.txt").read_text(encoding="utf-8").splitlines():
        project.depends_on(requirement)
    project.build_depends_on("pytest>=8.0,<10.0")


@task(description="Check the Security Audit Logging service and shared runtime modules")
def compile_service(logger):
    for directory in (SERVICE_DIR, PROJECT_ROOT / "shared", PROJECT_ROOT / "database"):
        for module in sorted(directory.glob("*.py")):
            compile(module.read_bytes(), str(module), "exec")
    logger.info("Security Audit Logging Python sources compile successfully")


@task(description="Run the isolated Security Audit Logging test suite")
@depends("compile_service")
def test_service():
    subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "tests/test_audit_api.py"],
        cwd=PROJECT_ROOT,
        check=True,
    )
