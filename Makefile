# CVE.ICU task runner

PYTHON ?= python

.PHONY: help install build refresh quick validate test test-coverage lint format typecheck check clean serve dev \
	rebuild-cna rebuild-cpe rebuild-cvss rebuild-cwe rebuild-growth rebuild-quality rebuild-all

help:
	@echo "CVE.ICU"
	@echo ""
	@echo "  install        Install Python dependencies"
	@echo "  build          Full site build from cached data"
	@echo "  refresh        Full site build with freshly downloaded data"
	@echo "  quick          Re-render templates only (uses web/data as is)"
	@echo "  validate       Check counting consistency of the current build"
	@echo "  serve          Serve web/ at http://localhost:8000"
	@echo "  dev            quick + serve"
	@echo ""
	@echo "  test           Run the test suite"
	@echo "  lint           ruff check and ruff format --check (what CI runs)"
	@echo "  format         Apply ruff formatting and safe fixes"
	@echo "  typecheck      mypy (what CI runs)"
	@echo "  check          lint + typecheck + test"
	@echo "  clean          Remove caches and coverage output (keeps the web/data snapshot)"
	@echo ""
	@echo "  rebuild-cna | rebuild-cpe | rebuild-cvss | rebuild-cwe | rebuild-growth | rebuild-quality | rebuild-all"

install:
	$(PYTHON) -m pip install -r requirements.txt

build:
	$(PYTHON) build.py

refresh:
	$(PYTHON) build.py --refresh-data

quick:
	$(PYTHON) data/scripts/quick_build.py

validate:
	$(PYTHON) build.py validate

test:
	$(PYTHON) -m pytest tests/ -q

test-coverage:
	$(PYTHON) -m pytest tests/ -q --cov=data --cov-report=term-missing

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

format:
	$(PYTHON) -m ruff check --fix .
	$(PYTHON) -m ruff format .

typecheck:
	$(PYTHON) -m mypy build.py data/*.py

check: lint typecheck test

# web/*.html and web/data are build output, but web/data is also the committed
# snapshot the invariant tests read, so clean never deletes it.
clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage coverage.xml htmlcov
	find . -name __pycache__ -type d -not -path "./.venv/*" -prune -exec rm -rf {} +

serve:
	@echo "Serving http://localhost:8000"
	cd web && $(PYTHON) -m http.server 8000

dev: quick serve

rebuild-cna:
	$(PYTHON) data/scripts/rebuild_cna.py

rebuild-cpe:
	$(PYTHON) data/scripts/rebuild_cpe.py

rebuild-cvss:
	$(PYTHON) data/scripts/rebuild_cvss.py

rebuild-cwe:
	$(PYTHON) data/scripts/rebuild_cwe.py

rebuild-growth:
	$(PYTHON) data/scripts/rebuild_growth.py

rebuild-quality:
	$(PYTHON) data/scripts/rebuild_data_quality.py

rebuild-all: rebuild-cna rebuild-cpe rebuild-cvss rebuild-cwe rebuild-growth rebuild-quality
	@echo "All analysis files rebuilt"
