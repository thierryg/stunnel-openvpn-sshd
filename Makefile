# Makefile — developer entry points. Every test that changes system state runs in a
# disposable container (tests/run-in-container.sh); nothing here modifies the host.
SHELL := /bin/bash
.DEFAULT_GOAL := help
IMAGE ?= svs-test:trixie
SH_FILES := $(shell find bin src modules ui tests -name '*.sh' -type f) $(wildcard modules/*/module.sh)

.PHONY: arch-b help lint shellcheck pylint test unit accesstrail integration iac distributions image clean-logs

help: ## Show this help
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

image: ## Build the test container image
	docker build -t $(IMAGE) tests/container

lint: shellcheck pylint ## All static checks

shellcheck: ## shellcheck on every shell script
	shellcheck -x $(SH_FILES)

pylint: ## Python syntax check of the access engine
	python3 -m py_compile modules/accesstrail/svsaccess/*.py

unit: ## bats unit tests (container, unprivileged)
	tests/run-in-container.sh -- bats -r tests/unit

accesstrail: ## pytest of the access engine (container)
	tests/run-in-container.sh -- python3 -m pytest -q tests/accesstrail

integration: ## Integration tests (container as root; network namespaces allowed, see run-in-container.sh)
	tests/run-in-container.sh --root --netns -- bats -r tests/integration

iac: ## Ansible lint/syntax + Salt render tests (container)
	tests/run-in-container.sh --root -- bash tests/iac/run.sh

distributions: ## Detection and package-mapping matrix in real distribution images
	tests/distributions/run-matrix.sh

test: lint unit accesstrail integration iac ## Full regression (no host changes)

clean-logs: ## Remove local logs and reports
	find logs -type f ! -name .gitkeep -delete

arch-b: ## Architecture B end-to-end test (2 containers, host wireguard module)
	tests/integration/wireguard-over-stunnel/run.sh
