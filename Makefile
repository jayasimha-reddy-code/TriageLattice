# TriageLattice — developer entry points.
#
# Everything here is a thin wrapper over `triagectl.py`, so the same
# operations are available without make if you prefer.

PY ?= python3
PORT ?= 8000
SCENARIO ?= lateral_movement
SPEED ?= 2000
OUT ?= reports

.DEFAULT_GOAL := help
.PHONY: help install run demo live evaluate test test-unit matrix audit audit-tamper \
        scenarios info lint clean clean-all clean-state gitignore-check

help:  ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

install:  ## Install runtime + test dependencies
	$(PY) -m pip install -r requirements.txt

run:  ## Start the dashboard + API on PORT (default 8000)
	$(PY) -m triagelattice --host 0.0.0.0 --port $(PORT)

demo:  ## Dashboard that immediately replays SCENARIO at SPEED
	$(PY) -m triagelattice --host 0.0.0.0 --port $(PORT) \
		--scenario $(SCENARIO) --speed $(SPEED) --autostart

evaluate:  ## Headless end-to-end run; writes $(OUT)/evaluation.json + reports
	$(PY) triagectl.py evaluate --scenario $(SCENARIO) --speed $(SPEED) --out $(OUT)

test:  ## Run the whole test suite
	$(PY) -m pytest tests/ -q

test-unit:  ## Run only the fast unit suites (no replay drive)
	$(PY) -m pytest tests/test_policy_guardian.py tests/test_predictive.py tests/test_swarm.py -q

lint:  ## Check documentation, text, routes, and configuration
	$(PY) tools/doc_links.py
	$(PY) tools/slop_audit.py
	$(PY) tools/route_audit.py
	$(PY) tools/config_audit.py

matrix:  ## PolicyGuardian adversarial matrix (must be 49/49)
	$(PY) triagectl.py policy-matrix --verbose

audit:  ## Verify the hash-chained audit trail
	$(PY) triagectl.py audit-verify

audit-tamper:  ## Prove tamper-evidence by flipping a record, then restoring it
	$(PY) triagectl.py audit-verify --tamper

scenarios:  ## Regenerate the replay datasets
	$(PY) triagectl.py scenarios

info:  ## Print the detected hardware profile and effective configuration
	$(PY) triagectl.py info

live:  ## Tail a live eve.json with demo mode OFF (EVE=/path/to/eve.json)
	$(PY) -m triagelattice --host 0.0.0.0 --port $(PORT) \
		--no-demo --source file --eve $(EVE)

clean:  ## Remove build artefacts (bytecode, caches, scratch files)
	$(PY) tools/clean.py

clean-all:  ## Remove build artefacts, runtime state, reports and environments
	$(PY) tools/clean.py --all --dry-run
	@printf '\nRe-run with  make clean-all CONFIRM=1  to actually remove them.\n'
	@[ -z "$(CONFIRM)" ] || $(PY) tools/clean.py --all --quiet

clean-state:  ## Delete the runtime database, ledger, key and reports (fresh slate)
	$(PY) tools/clean.py --state --quiet
	@printf 'Restart the server: the database, ledger and signing key are recreated.\n'

gitignore-check:  ## Show tracked paths the ignore file would have excluded
	git ls-files -ci --exclude-standard
