# Makefile for the Vulnerability Management service (Service 7) - Elias Ghanem
#
# Run every target from this directory (services/vulnerabilities):
#     make <target>            (Windows with MinGW: mingw32-make <target>)
# PYTHON and PYB default to the commands on PATH (activate the project venv).

PYTHON ?= python
PYB ?= pyb
ROOT = ../..
SERVICE = vulnerabilities
TESTS = tests/test_vulnerabilities_api.py tests/test_vulnerabilities_unit.py tests/test_vulnerabilities_status_codes.py
IMAGE = security-incidents/vulnerabilities:2.0.0
LABEL ?= run

.PHONY: help install build test coverage profile index-benchmark run package docker-build docker-up docker-down clean

help:
	@echo "install          install runtime and development dependencies"
	@echo "build            PyBuilder build: stage sources, run tests, assemble the distribution"
	@echo "test             run the Service 7 pytest suites"
	@echo "coverage         run the tests with coverage (terminal + HTML report in reports/coverage)"
	@echo "profile          cProfile, line_profiler and memory_profiler workload (LABEL=before|after)"
	@echo "index-benchmark  query plans and timings with and without the vulnerability indexes"
	@echo "run              start the service locally on port 5007"
	@echo "package          PyBuilder publish: wheel and source distribution in target/dist"
	@echo "docker-build     build the service's Docker image"
	@echo "docker-up        start the service and its dependencies with Docker Compose"
	@echo "docker-down      stop the Compose deployment (the database volume is kept)"
	@echo "clean            remove build, coverage and cache output"

install:
	$(PYTHON) -m pip install -r requirements.txt -r $(ROOT)/requirements-dev.txt

build:
	$(PYB) clean package

test:
	cd $(ROOT) && $(PYTHON) -m pytest -v $(TESTS)

coverage:
	cd $(ROOT) && $(PYTHON) -m pytest -q $(TESTS) --cov=services/$(SERVICE) --cov-config=services/$(SERVICE)/.coveragerc --cov-report=term-missing --cov-report=html:services/$(SERVICE)/reports/coverage

profile:
	cd $(ROOT) && $(PYTHON) -m services.$(SERVICE).profiling.profile_vulnerabilities $(LABEL)

index-benchmark:
	cd $(ROOT) && $(PYTHON) -m services.$(SERVICE).profiling.index_benchmark

run:
	cd $(ROOT) && $(PYTHON) -m services.$(SERVICE).app

package:
	$(PYB) clean publish

docker-build:
	cd $(ROOT) && docker build -f services/$(SERVICE)/Dockerfile -t $(IMAGE) .

docker-up:
	cd $(ROOT) && docker compose up -d --build $(SERVICE)

docker-down:
	cd $(ROOT) && docker compose down

clean:
	$(PYTHON) -c "import shutil; [shutil.rmtree(p, ignore_errors=True) for p in ('target', 'reports', '__pycache__', 'profiling/__pycache__')]"
