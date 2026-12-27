<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Testing Strategy & Verified v1.1.0 Evidence — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

All linters, typechecks, unit/protocol/integration tests, mutation suites, security scans, and clean-room tarball verifications execute strictly inside serialized non-root ephemeral Docker containers (QA-11X Rule Zero, `QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `--network none` for offline suites).

## Verified v1.1.0 Enterprise Quality Gates

| Gate | Command (`scripts/qa.sh` / `Makefile`) | Threshold | Verified v1.1.0 Result |
| :--- | :--- | :--- | :--- |
| **TypeScript + ESLint + Secret Scan** | `./scripts/qa.sh lint` (`make qa-lint`) | `0` TS errors, `0` ESLint warnings (`CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`), `0` Trivy secrets | **PASS** (`0` errors, `0` warnings, `0` secrets) |
| **Prettier Format** | `./scripts/qa.sh format` (`make qa-format`) | 100% formatted (incl. `architecture/*.json`, `schemas/*.json`) | **PASS** |
| **Unit, Protocol & Real-World Integration Suite** | `./scripts/qa.sh unit` (`make qa-unit`) | Vitest `v8` `perFile: true >= 95%` across all 44 `src/` files (incl. `src/index.ts`) | **PASS** (`17` test files, `57/57` tests; **99.63% lines / 97.26% branches / 99.71% funcs**, `>= 95%` every file) |
| **Mutation Testing (Stryker)** | `./scripts/qa.sh mutation` (`make qa-mutation`) | `MSI >= 80%` across 21 critical security/client/HTTP/envelope/service modules | **PASS** (**81.67% MSI**; `2172` killed + `25` timeout / `2690` mutants, `0` errors) |
| **Supply Chain & IaC Security** | `./scripts/qa.sh security` (`make qa-security`) | `0` HIGH/CRITICAL (`pnpm audit --prod` + Trivy secret/misconfig/vuln + `0600` credential checks) | **PASS** (`0` HIGH/CRITICAL) |
| **Packaging, Manifest Parity & Clean-Room Smoke** | `./scripts/qa.sh pack`, `./scripts/publicar-mcp.sh --dry-run --registry`, `./scripts/smoke-npmjs-install.sh` | Strict tarball allowlist, symlink bin execution, `mcp-publisher validate`, stdio `19`/`36` tools + Streamable HTTP `/healthz`/`/mcp`/`/metrics`, `0` leaks | **PASS** (`server.json` valid via `mcp-publisher v1.8.16`; offline symlink + stdio + HTTP tarball smoke passed) |
| **Architecture & EARS Spec Conformance** | `validate_calm_architecture` + `certify_11x_gate` | FINOS CALM 1.2 valid + `REQ-001`..`REQ-030` all `PASS` | **PASS** (`7` nodes, `6` relationships, `7` controls; `30/30` EARS PASS) |

## Test Suites (17 Files, 57 Tests)

- **Unit & Security Core (`tests/unit/securityFoundation.test.ts`, `configInventory.test.ts`, `clientHubOci.test.ts`, `coverageEdges.test.ts`):** `0600` file guard, anti-symlink, `DOCKERHUB_DATA_DIR` path confinement, validators/ReDoS, fail-closed `SEC-06`/`SEC-10` redactor, `undici.Agent` DNS pinning & IPv4/IPv6 CIDR/private ranges, air-gap offline mode, single-flight JWT auth, rate-limit tracker, circuit breaker, local `RETIRED_ENDPOINT_FORBIDDEN` block, and unmocked `FakeDockerHubServer` (Hub API v2 + OCI Registry v2).
- **Guardrails, Safe Mode, SecOps & Mutation Hardening (`tests/unit/guardrailsAndSafeMode.test.ts`, `secOpsAndCompliance.test.ts`, `wave2EdgeBranches.test.ts`, `mutationHardening.test.ts`, `mutationHardeningV11.test.ts`):** `D1`–`D8` (incl. fail-closed single-tag D2/D3 block and non-overridable `D7`), HMAC-SHA256 Safe Mode (`TTL <= 300s`, `timingSafeEqual`, cross-process `0600` `SafePlanJournal` anti-replay), governed tag pruning (`max_delete <= 100`), `HUB-SEC-001..016` (zero hardcoded `PASS`, verified `baseline_file` SHA-256/Ed25519 drift), Ops-11X digest/N-1 verifier, and `0600` SARIF 2.1.0 + portable basename `.sha256`.
- **Tri-Modal State Invariants & Barrel Exports (`tests/unit/trimodalInvariants.test.ts`, `tests/fixtures/trimodalFixtures.ts`):** QA-11X L13 Virgin/Nominal/Degraded state transitions, public `src/index.ts` barrel export validation, and zero `devDependencies` imported in compiled `dist/`.
- **Real MCP SDK Protocol Contract (`tests/protocol/mcpSdkContract.test.ts`):** Exercises all 36 tools across 4 profiles (`19/28/35/36`), 4 `dockerhub://` resources, and 4 `SEC-17` `sop_*` prompts over real `@modelcontextprotocol/sdk` `InMemoryTransport` + `Client`.
- **Streamable HTTP, CLI & Manifest Drift (`tests/unit/httpStreamable.test.ts`, `cliCommands.test.ts`, `schemaDrift.test.ts`):** Fail-closed Bearer/RBAC/JWT (`nbf`) auth, Host + IPv4/IPv6 CIDR allowlists, 6 OWASP OSHP headers, JSON-RPC batch `400` rejection, `415`/`413`/`429`, `/healthz`, persistent-bundle Prometheus `/metrics`, all 13 CLI subcommands (incl. `plan execute`), `QA-CLI-TTY-01`, `--quiet-ok <= 512 B`, and `package.json`/`server.json`/CALM/`schemas/dockerhub-endpoints-v2.json`/`dist/cli.js --version` parity.
- **Real-World Subprocess, Network & Infra Integration (`tests/integration/cliSubprocessReal.test.ts`, `networkRealWorld.test.ts`, `scriptsAndInfra.test.ts`):** Spawns real symlinked `dist/cli.js` subprocesses (`serve --transport=http` + `SIGTERM`, non-TTY stdio pipe, cross-process `prune -> plan execute -> anti-replay`, moved SARIF `sha256sum -c`), real TCP timeout aborts, 2-server cross-origin `307` blob redirects stripping `Authorization`, `Transfer-Encoding: chunked` stream cutoff, `undici.Agent` DNS rebinding protection, and sandboxed script/compose/Makefile/CI contract checks.

Full specification details live in [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md).
