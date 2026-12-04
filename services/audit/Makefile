PYTHON ?= python
PYB ?= pyb
IMAGE ?= eece435l-audit:local

.PHONY: install build test coverage package

build:
	$(PYB) compile_service

install:
	$(PYTHON) -m pip install -r requirements.txt "pybuilder>=0.13,<0.14" "pytest>=8,<10" "coverage>=7,<8" "line_profiler>=4,<6" "memory_profiler>=0.61,<1"

test:
	$(PYB) test_service

coverage:
	cd ../.. && $(PYTHON) -m coverage run --source=services.audit.app,services.audit.routes -m pytest -q tests/test_audit_api.py
	cd ../.. && $(PYTHON) -m coverage report -m

package:
	docker build -f Dockerfile -t $(IMAGE) ../..
