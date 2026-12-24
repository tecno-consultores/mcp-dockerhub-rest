<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Testing Strategy & Verified v1.0.0 Evidence — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

All linters, typechecks, unit/protocol tests, mutation suites, security scans, and tarball verifications execute strictly inside serialized non-root ephemeral Docker containers (QA-11X Rule Zero, `QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `--network none` for offline suites).

## Verified v1.0.0 Enterprise Quality Gates

| Gate | Command (`scripts/qa.sh` / `Makefile`) | Threshold | Verified v1.0.0 Result |
| :--- | :--- | :--- | :--- |
| **TypeScript + ESLint + Secret Scan** | `./scripts/qa.sh lint` (`make qa-lint`) | `0` TS errors, `0` ESLint warnings (`CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`), `0` Trivy secrets | **PASS** (`0` errors, `0` warnings, `0` secrets) |
| **Prettier Format** | `./scripts/qa.sh format` (`make qa-format`) | 100% formatted | **PASS** |
| **Unit, Security & Real SDK Protocol Suite** | `./scripts/qa.sh unit` (`make qa-unit`) | Vitest `v8` `perFile: true >= 95%` (lines, stmts, branches, funcs) | **PASS** (`11` test files, `34/34` tests; **99.91% lines / 97.79% branches / 99.81% funcs**, `>= 95%` every file) |
| **Mutation Testing (Stryker)** | `./scripts/qa.sh mutation` (`make qa-mutation`) | `MSI >= 80%` across 13 critical security/client/HTTP/envelope modules | **PASS** (**84.14% MSI**; `1230` killed + `27` timeout / `1494` mutants, `0` errors) |
| **Supply Chain & IaC Security** | `./scripts/qa.sh security` (`make qa-security`) | `0` HIGH/CRITICAL (`pnpm audit --prod` + Trivy secret/misconfig/vuln) | **PASS** (`0` HIGH/CRITICAL) |
| **Packaging, Manifest Parity & Clean-Room Smoke** | `./scripts/qa.sh pack`, `./scripts/publicar-mcp.sh --dry-run --registry`, `./scripts/smoke-npmjs-install.sh` | Strict tarball allowlist, `mcp-publisher validate`, stdio `19`/`36` tools, `0` leaks | **PASS** (`server.json` valid via `mcp-publisher v1.8.16`; offline tarball smoke passed) |
| **Architecture & EARS Spec Conformance** | `validate_calm_architecture` + `certify_11x_gate` | FINOS CALM 1.2 valid + `REQ-001`..`REQ-026` all `PASS` | **PASS** (`6` nodes, `5` relationships, `3` controls; `26/26` EARS PASS) |

## Test Suites

- **Unit & Security Core (`tests/unit/securityFoundation.test.ts`, `configInventory.test.ts`, `clientHubOci.test.ts`):** `0600` file guard, anti-symlink, validators/ReDoS, fail-closed `SEC-06`/`SEC-10` redactor, anti-SSRF DNS guard, air-gap offline mode, single-flight JWT auth, rate-limit tracker, circuit breaker, local `RETIRED_ENDPOINT_FORBIDDEN` block, and unmocked `FakeDockerHubServer` (Hub API v2 + OCI Registry v2).
- **Guardrails, Safe Mode & SecOps (`tests/unit/guardrailsAndSafeMode.test.ts`, `secOpsAndCompliance.test.ts`, `wave2EdgeBranches.test.ts`, `mutationHardening.test.ts`):** `D1`–`D8` (incl. non-overridable `D7`), HMAC-SHA256 Safe Mode (`TTL <= 300s`, `timingSafeEqual`, anti-replay), governed tag pruning (`max_delete <= 100`), `HUB-SEC-001..016`, Ops-11X digest/N-1 verifier, drift snapshots, and `0600` SARIF 2.1.0 + `.sha256`.
- **Real MCP SDK Protocol Contract (`tests/protocol/mcpSdkContract.test.ts`):** Exercises all 36 tools across 4 profiles (`19/28/35/36`), 4 `dockerhub://` resources, and 4 `SEC-17` `sop_*` prompts over real `@modelcontextprotocol/sdk` `InMemoryTransport` + `Client`.
- **Streamable HTTP, CLI & Manifest Drift (`tests/unit/httpStreamable.test.ts`, `cliCommands.test.ts`, `schemaDrift.test.ts`):** Fail-closed Bearer/RBAC/JWT auth, Host/CIDR allowlists, 6 OWASP OSHP headers, `415`/`413`/`429`, `/healthz`, Prometheus `/metrics`, all 12 CLI subcommands, `QA-CLI-TTY-01`, `--quiet-ok <= 512 B`, and `package.json`/`server.json`/CALM/`dist/cli.js --version` parity.

Full specification details live in [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md).
