<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

All notable changes to `@sinfallas/mcp-dockerhub-rest` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned
- Dedicated offline `mcp-dockerhub-lab` Ground-Truth Lab repository (`QA-LAB-11X-STD`) and `docs-11x` portal publication.

## [1.0.0] - 2026-12-24

### Added
- **Wave 0 — QA-11X Enterprise Governance & Approved EARS Specifications:**
  - Established Enterprise QA-11X configuration (`.qa-11x.json` v3 with `tier: "enterprise"`, `specsDir: "specs"`, `requireFeatureSpecs: true`, `roadmapPolicy: "living"`), `AGENTS.md`, `LICENSE` (MIT), `.github/CODEOWNERS`, `.agents/boundaries.json`, `docs/adr/0001-record-architecture-decisions.md`, FINOS CALM 1.2 model (`architecture/mcp-dockerhub-rest.calm.json`), and complete approved v1 specification suite (`specs/mcp-dockerhub-rest-v1-core.spec.md`, `REQ-001`..`REQ-026`, plus 4 technical design specs).
- **Wave 1 (`v0.1.0`) — Strict TypeScript Foundation, Security Core & Dual Hub/OCI Client (`REQ-001`..`REQ-011`, `REQ-024`):**
  - Strict TypeScript (`Node >= 20.19.0`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`), ESLint (`CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`), Prettier, Vitest `v8` (`perFile: true >= 95%`), Stryker (`MSI >= 80%`), Rule Zero non-root Docker QA harness (`Makefile`, `docker-compose.qa.yml`, `scripts/qa.sh`, `scripts/verificar-secretos.sh`, `scripts/auditar-infra.sh`, `scripts/actualizar-grafos-graphify.sh`), `lefthook.yml`, and read-only CI (`.github/workflows/qa-11x-pr.yml`).
  - Split-credential single/multi-account configuration (`src/config/{env,profiles,inventory}.ts`), POSIX `0600` & anti-symlink `fileGuard`, strict validators & ReDoS-safe regexes, fail-closed recursive `SEC-06`/`SEC-10` redactor, HTTPS `:443` anti-SSRF DNS guard with air-gap offline mode, and `0600` NDJSON audit logger.
  - Dual HTTPS-only native clients (`HubClient` with single-flight `POST /v2/auth/token`, proactive refresh, `X-RateLimit-*` + `429 Retry-After` backoff, per-account circuit breaker, bounded pagination, and hard local `RETIRED_ENDPOINT_FORBIDDEN` block on Dec-2023 Image Management routes; `OciClient` for multi-arch indexes, digests, config/labels, referrers, and `RateLimit-*` pull telemetry) plus unmocked local `FakeDockerHubServer`.
- **Wave 2 (`v0.2.0`) — Guardrails `D1`–`D8`, Hybrid Safe Mode, 36 MCP Tools & Ops-11X SecOps (`REQ-012`..`REQ-020`):**
  - Layered `D1`–`D8` destructive guardrails (including non-overridable `D7` self-token protection and `N-1` rollback digest protection) and HMAC-SHA256 Hybrid Safe Mode planner (`TTL <= 300s`, `timingSafeEqual`, single-use anti-replay).
  - Policy-driven tag pruning (`hub_prune_tags_plan` / `hub_execute_safe_plan`, `max_delete <= 100`, `keep_last`, age/stale/regex filters, `D8` shared digest reclaim protection).
  - 36 curated MCP tools across 4 profiles (`sre-ro`: 19 default read-only, `release-ops`: 28, `admin-ops`: 35, `full`: 36) with Zod validation, `outputSchema`, dual `content` + `structuredContent` envelopes (`<= 16 KiB`), MCP annotations, 4 `dockerhub://` resources, and 4 `SEC-17`-sanitized `sop_*` prompts verified over real MCP SDK `InMemoryTransport`.
  - Deterministic `HUB-SEC-001..016` posture auditor (zero hardcoded `PASS`), Ops-11X `hub_verify_ops11x_digest` (`OPS-IMG-SYNTHETIC-DIGEST` + `OPS-BACKUP-BEFORE-MUTATE-01`), canonical `0600` drift snapshots (SHA-256/Ed25519), and `0600` SARIF 2.1.0 + `.sha256` exporter.
- **Wave 3 (`v1.0.0` GA) — Hardened Streamable HTTP, 12-Command Agent-First CLI & Sovereign Publishing (`REQ-021`..`REQ-026`):**
  - Hardened Stateless Streamable HTTP (`POST /mcp`, Static Bearer `>= 32` / `0600` RBAC YAML / local `ES256`–`RS256` JWT, Host/CIDR allowlists, 6 OWASP OSHP headers, `415`/`413`/`429` enforcement, private `/healthz`, authenticated Prometheus `/metrics`, `0600` NDJSON audit log).
  - Complete 12-subcommand CLI (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `repo`, `tag`, `prune`, `audit`, `upgrade`, `completion`) with `QA-CLI-TTY-01` interactive anti-hang, cleartext secret flag rejection (exit `6`), `--json`, `--quiet-ok <= 512 B`, and SSRF-safe `doctor --live` / `upgrade` npm check.
  - Packaged `assets/SKILL.md` (`< 16 KB`), offline endpoint catalog (`schemas/dockerhub-endpoints-v2.json`), Official MCP Registry manifest (`server.json`, validated by SHA-256-pinned `mcp-publisher v1.8.16`), automated parity test (`tests/unit/schemaDrift.test.ts`), sovereign non-root Docker publisher (`scripts/publicar-mcp.sh`), and clean-room tarball verifier (`scripts/smoke-npmjs-install.sh`).
