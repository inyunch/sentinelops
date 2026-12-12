# Each check runs only when the files it needs exist, so the repo works from day one.
SHELL := /bin/bash
TF_DIR := infra
PLAN_DIR := infra/envs/sandbox

.PHONY: setup up down verify-fast verify verify-weekly test lint fp-budget

# On Windows, `python3` may be the App Installer redirector (exits 49): fall back to `python`.
PYTHON ?= $(shell python3 -c "" >/dev/null 2>&1 && echo python3 || echo python)
# Tests and scripts use the project venv when it exists, even if it is not activated (e.g. in hooks).
VENV_PY := $(firstword $(wildcard .venv/Scripts/python.exe .venv/bin/python) $(PYTHON))

setup:  ## local venv with test dependencies (no cloud account needed)
	$(PYTHON) -m venv .venv
	@bin=.venv/bin; [ -d .venv/Scripts ] && bin=.venv/Scripts; \
	  $$bin/python -m pip install -q -r requirements-dev.txt && \
	  echo "run: . $$bin/activate && make verify-fast"

up:
	@echo "TODO: start the local stack (k3d / docker compose)"

down:
	@echo "TODO: stop the local stack"

lint:
	@if find $(TF_DIR) -name '*.tf' 2>/dev/null | grep -q .; then \
	  terraform fmt -check -recursive $(TF_DIR) && tflint --chdir=$(TF_DIR) --recursive; \
	else echo "lint: no Terraform yet, skipped"; fi
	@if find src tests scripts -name '*.py' 2>/dev/null | grep -q .; then ruff check src tests scripts; \
	else echo "lint: no Python yet, skipped"; fi

test:
	@if find tests -name 'test_*.py' 2>/dev/null | grep -q .; then $(VENV_PY) -m pytest -q; \
	else echo "test: no tests yet, skipped"; fi

verify-fast: lint test
	@if find $(TF_DIR) -name '*.tf' 2>/dev/null | grep -q .; then \
	  checkov -d $(TF_DIR) --quiet --compact; \
	else echo "checkov: no Terraform yet, skipped"; fi
	@if command -v gitleaks >/dev/null; then gitleaks detect --no-banner; \
	else echo "gitleaks: not installed, skipped"; fi

verify: verify-fast
	conftest verify -p policy/
	@if [ -f $(PLAN_DIR)/tfplan ]; then \
	  terraform -chdir=$(PLAN_DIR) show -json tfplan > tfplan.json && conftest test tfplan.json -p policy/; \
	else echo "policy: no tfplan yet, skipped"; fi

fp-budget:  ## false-positive budget over the flaws.cloud CloudTrail logs (~240 MB download into data/)
	PYTHONPATH=src $(VENV_PY) scripts/flaws_fp_budget.py

verify-weekly:
	-mutmut run
