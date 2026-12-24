<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Testing Strategy — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

All linters, typechecks, unit/protocol tests, mutation suites, and security scans execute strictly inside serialized non-root ephemeral Docker containers (QA-11X Rule Zero, `QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `--network none` for offline suites).

## Planned Enterprise Quality Gates (Starting Wave 1)

- **Wave 0 (Current — `DOCS_ONLY`):** FINOS CALM validation (`validate_calm_architecture`), EARS spec format/traceability check (`specs/mcp-dockerhub-rest-v1-core.spec.md`, `Status: DRAFT`), and QA-11X Enterprise certification (`certify_11x_gate`).
- **TypeScript Strict + ESLint (`make qa-lint`):** `0` warnings, `CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, `no-explicit-any`, offline Trivy secret scan.
- **Format (`make qa-format`):** Prettier verification across `src/`, `tests/`, configs, and workflows.
- **Unit, Security & Protocol Matrix (`make qa-unit`):** Vitest `v8` coverage with `perFile: true` (`>= 95%` lines, statements, branches, functions) using real MCP SDK `InMemoryTransport` and an unmocked local `FakeDockerHubServer` (Hub API v2 + OCI Registry v2).
- **Mutation Testing (`make qa-mutation`):** Stryker Mutator `MSI >= 80%` on security, guardrail, redactor, Safe Mode, and API client modules.
- **Supply Chain & Packaging (`make qa-security` / `make qa-pack`):** `pnpm audit --prod --audit-level=high`, Trivy `0` HIGH/CRITICAL, `pnpm pack --dry-run`, and isolated `--prod` tarball CLI smoke test.
- **Ground-Truth Lab:** Dedicated offline `mcp-dockerhub-lab` (`QA-LAB-11X-STD`, `6+` trimodal/adversarial scenarios, `--network none`, `--json <= 2 KB`).

Full details are specified in [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md).
