
import subprocess
import sys
from pathlib import Path

from pybuilder.core import use_plugin, init, task, description

use_plugin("python.core")
use_plugin("python.install_dependencies")

name = "security-incident-assets"
version = "2.0.0"
summary = "Asset Management Service"
default_task = "build_service"

ROOT = Path(__file__).resolve().parents[2]


@init
def initialize(project):
    project.depends_on("Flask", ">=3.0,<4.0")
    project.depends_on("requests", ">=2.31,<3.0")
    project.depends_on("python-dotenv", ">=1.0,<2.0")
    project.depends_on("PyJWT", ">=2.8,<3.0")
    project.build_depends_on("pytest", ">=8.0,<10.0")


@task
@description("Compile the Assets service Python source files")
def build_service():
    subprocess.run(
        [sys.executable, "-m", "compileall",
 "-f", "-l", "services/assets"],
        cwd=ROOT,
        check=True,
    )
    print("Assets service build completed successfully.")


@task
@description("Run the Assets service automated tests")
def test_service():
    subprocess.run(
        [sys.executable, "-m", "pytest",
         "tests/test_assets_api.py", "-v"],
        cwd=ROOT,
        check=True,
    )

