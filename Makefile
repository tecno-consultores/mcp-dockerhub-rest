# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: help lint unit mutation security pack clean all \
	qa-install qa-lock qa-build qa-lint qa-format qa-typecheck qa-unit \
	qa-mutation qa-security qa-pack qa-all

help:
	@echo "QA-11X Enterprise Targets (Rule Zero Non-Root Ephemeral Docker via ./scripts/qa.sh):"
	@echo "  make qa-lock         Generate/update pnpm-lock.yaml and install dependencies in Docker"
	@echo "  make qa-install      Install dependencies via pnpm install --frozen-lockfile --ignore-scripts"
	@echo "  make qa-build        Compile TypeScript dist/ bundle"
	@echo "  make qa-typecheck    Run strict TypeScript check"
	@echo "  make qa-lint         Run TypeScript typecheck, ESLint (--max-warnings 0), and offline secret scan"
	@echo "  make qa-format       Run Prettier format check"
	@echo "  make qa-unit         Run Vitest suite with >=95% per-file coverage thresholds"
	@echo "  make qa-mutation     Run Stryker mutation testing (MSI >= 80%)"
	@echo "  make qa-security     Run pnpm audit --prod, offline secret scan & Trivy IaC/CVE audit"
	@echo "  make qa-pack         Verify pnpm pack --dry-run and isolated --prod .tgz symlink CLI smoke test"
	@echo "  make qa-all          Run full QA-11X Wave gate (lint, format, unit, pack)"
	@echo "  make clean           Clean L1 ephemeral caches (preserving reports/ and dist/)"

qa-lock:
	bash ./scripts/qa.sh lock

qa-install:
	bash ./scripts/qa.sh install

qa-build:
	bash ./scripts/qa.sh build

qa-typecheck:
	bash ./scripts/qa.sh typecheck

qa-lint:
	bash ./scripts/qa.sh lint

qa-format:
	bash ./scripts/qa.sh format

qa-unit:
	bash ./scripts/qa.sh unit

qa-mutation:
	bash ./scripts/qa.sh mutation

qa-security:
	bash ./scripts/qa.sh security

qa-pack:
	bash ./scripts/qa.sh pack

qa-all:
	bash ./scripts/qa.sh all

lint: qa-lint
unit: qa-unit
mutation: qa-mutation
security: qa-security
pack: qa-pack
all: qa-all

clean:
	bash ./scripts/limpieza.sh
