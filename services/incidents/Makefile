.PHONY: install build test clean package

install:
	python -m pip install -r ../../requirements.txt
	python -m pip install pybuilder

build:
	pyb build_service

test:
	pyb test_service

clean:
	python -c "import shutil; shutil.rmtree('target', ignore_errors=True); shutil.rmtree('__pycache__', ignore_errors=True)"

package:
	python -c "from pathlib import Path; from zipfile import ZipFile; Path('target').mkdir(exist_ok=True); z = ZipFile('target/incidents-service.zip', 'w'); [z.write(f, f.as_posix()) for f in [Path('app.py'), Path('routes.py'), Path('__init__.py'), Path('build.py'), Path('Makefile')]]; z.close()"

