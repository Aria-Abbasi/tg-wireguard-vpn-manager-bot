PYTHON ?= python3
VENV := .venv
VENV_PY := $(VENV)/bin/python
RUN_PY := $(if $(wildcard $(VENV_PY)),$(VENV_PY),$(PYTHON))

.PHONY: install test lint format run check clean

install:
	$(PYTHON) -m venv $(VENV)
	$(VENV_PY) -m pip install --upgrade pip
	$(VENV_PY) -m pip install -e ".[dev]"

test:
	$(RUN_PY) -m pytest -q

lint:
	$(RUN_PY) -m ruff check .

format:
	$(RUN_PY) -m ruff format .

run:
	@set -a; [ ! -f .env ] || . ./.env; set +a; $(RUN_PY) main.py

check:
	@set -a; [ ! -f .env ] || . ./.env; set +a; $(RUN_PY) main.py --check

clean:
	rm -rf .pytest_cache .ruff_cache build dist
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
