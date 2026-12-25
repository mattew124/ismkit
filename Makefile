# `make help` lists the targets. `make check` is what CI runs.
.DEFAULT_GOAL := help
VENV ?= .venv
BIN := $(VENV)/bin
.PHONY: help setup hooks check lint test secrets ship
setup: hooks ## Virtual environment with the development tools, and the git hooks
	python3 -m venv $(VENV) && $(BIN)/pip install -q -e ".[dev]"
hooks: ## Turn on the pre-commit secret scan for this clone
	git config core.hooksPath scripts/githooks
check: secrets lint test ## Everything CI runs
lint: ## Style and types
	$(BIN)/ruff check . && $(BIN)/ruff format --check . && $(BIN)/mypy
test: ## Tests with coverage
	$(BIN)/pytest -q --cov=ismkit
secrets: ## Scan every commit for secrets
	scripts/gitleaks.sh history
ship: ## Squash-merge when every check is green: PR=<number>, or PRS="<number> <number>" in that order
	@test -n "$(PR)$(PRS)" || { echo 'usage: make ship PR=<number>, or PRS="<number> <number>"'; exit 2; }
	scripts/ship.sh $(PR) $(PRS)
help: ## This list
	@awk 'BEGIN {FS = ":.*## "} /^[a-z][a-z-]*:.*## / {printf "  %-9s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
