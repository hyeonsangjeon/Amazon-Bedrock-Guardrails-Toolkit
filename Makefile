PYTHON ?= $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi)

.PHONY: eval eval-live test lint fetch-samples verify-datasets clean help

help:
	@echo "Amazon Bedrock Guardrails Toolkit — Multi-Backend Agent Firewall & Eval Harness"
	@echo ""
	@echo "Targets:"
	@echo "  make eval             Run reproducible offline + historical Bedrock eval & generate Pareto SVG"
	@echo "  make eval-live        Run live eval against configured cloud/local backends (Bedrock/Azure/Ollama/MLX)"
	@echo "  make test             Run pytest suite (unit, legacy compat, audit zero-leak, MCP E2E)"
	@echo "  make lint             Run ruff linter on guardrail_toolkit/, scripts/, and tests/"
	@echo "  make fetch-samples    Verify/prepare lightweight offline sample datasets"
	@echo "  make verify-datasets  Verify SHA-256 integrity of sample datasets against datasets/manifest.json"
	@echo "  make clean            Remove generated results/ and local caches"

eval:
	$(PYTHON) -m guardrail_toolkit.eval.runner --mode offline --output-dir results --update-docs-svg

eval-live:
	$(PYTHON) -m guardrail_toolkit.eval.runner --mode live --output-dir results

test:
	$(PYTHON) -m pytest -v

lint:
	$(PYTHON) -m ruff check guardrail_toolkit scripts tests

fetch-samples:
	$(PYTHON) scripts/fetch_datasets.py sample

verify-datasets:
	$(PYTHON) scripts/fetch_datasets.py verify --mode sample

clean:
	rm -rf results .pytest_cache .ruff_cache
