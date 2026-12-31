<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

All notable changes to `@sinfallas/mcp-dockerhub-rest` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned
- Evaluate v2 multi-registry opt-in OCI Registry v2 adapters (GHCR, Zot, Harbor) and automated SBOM/attestation diffing (`Milestone 5`).

## [1.2.1] - 2026-12-31

### Fixed
- **Docker Hub CloudFront OCI Blob CDN Allowlist (`src/security/ssrfGuard.ts`):** Added `production.cloudfront.docker.com` and the strict suffix `.cloudfront.docker.com` to the `oci-blob` SSRF allowlist (in parity with `.cloudflare.docker.com` and `.r2.cloudflarestorage.com`) so presigned OCI config blob `307` redirects from `registry-1.docker.io` to Docker Hub's AWS CloudFront CDN succeed cleanly while still stripping `Authorization`/`Cookie` headers and blocking lookalike domains (`evil-cloudfront.docker.com`, `evil.cloudfront.net`).
- **CI Trivy Vulnerability DB `/tmp` tmpfs Headroom (`scripts/auditar-infra.sh`):** Increased the online Trivy vulnerability DB download container `--tmpfs /tmp` limit from `size=128m` to `size=1g` to prevent `no space left on device` failures when staging the `>=150 MiB` `trivy-db:2` OCI artifact in cold-cache GitHub Actions runners, with a regression assertion in `tests/integration/scriptsAndInfra.test.ts`.

### Added
- **27-Module Stryker Mutation Certification (`84.41%` MSI):** Added `tests/unit/mutationHardeningV12.test.ts` raising unit/protocol/integration coverage to `21` files / `80/80` tests (`99.63%` lines / `97.55%` branches / `99.72%` functions) and certifying all `27` critical Stryker modules at **`84.41%` MSI** (`3,361` killed, `78` timeout, `0` errors across `4,074` scored mutants; `postureRules.ts` `97.54%`, `safePlanExecutor.ts` `97.85%`, `webhookService.ts` `95.38%`, `outputEnvelope.ts` `86.58%`).
- **Milestone 4 Graduated (`100%` Complete):** Published `@sinfallas/mcp-dockerhub-rest@1.2.0` live on `npmjs.org` and the Official MCP Registry (`io.github.tecno-consultores/mcp-dockerhub-rest@1.2.0`), passed live clean-room `./scripts/smoke-npmjs-install.sh 1.2.0`, certified standalone `mcp-dockerhub-lab` Round 2 (`6/6` offline scenarios, `23/23` BATS, `4/4` Node harness tests), and delivered Single-Writer EN/ES handoff proposals to `docs-11x/propuestas/` and `ops-11x-website/propuestas/`.

## [1.2.0] - 2026-12-29

### Security
- **Portable Safe Mode Guardrail Ordering (`executePortableSafePlan`):** Verified HMAC signature, expiry, and anti-replay state non-destructively BEFORE running `enforceActionGuardrails` against the verified plan (closing action-spoofing bypasses on in-memory plans and enforcing `D1` against every `target.id` on `delete_repository`).
- **Streamable HTTP `dockerhub:read` Scope Enforcement:** Rejected `POST /mcp` requests from metrics-only or empty-scope principals with `403 Forbidden`.
- **Anti-SSRF Stream Lifecycle & Offline Webhook Egress:** Kept custom `undici.Agent` open until response body consumption/cancellation completes (preventing streaming deadlocks and leaking connections on oversized/redirect responses) and enforced `OFFLINE_MODE_ACTIVE` before DNS lookup in `createWebhook`.
- **Dangling-Symlink & Pre-`mkdirSync` Hardening:** Verified symlink ancestors before `mkdirSync` in `fileGuard.ts` and replaced `fs.existsSync` with `lstatSync` across `fileGuard.ts`, `pathConfinement.ts`, and `safePlanJournal.ts` so dangling symlinks fail closed with `FILE_PERMISSION_ERROR`.
- **Error Envelope Redaction & Capping:** Redacted untrusted `account` and `hint` fields and capped oversized payloads in `buildErrorToolResult`.
- **Rule Zero Scripts & Publish Guards:** Enforced Guard `G2` (`qa.sh pack`) on live publish and allowlisted `NPM_TOKEN`/`MCP_GITHUB_TOKEN` in `scripts/publicar-mcp.sh`; removed `MCP_DOCKERHUB_SKIP_TRIVY` bypass, hardened symlink/recursive secret checks in `scripts/verificar-secretos.sh`, and added `read_only`, `init`, `flock`, resource limits, and `.env*` masking across `docker-compose.qa.yml` and `scripts/*.sh`.

### Fixed
- Aligned `diffNamespaceState` and `auditSecurityPosture` snapshot hydration and pagination caps (`SNAPSHOT_REPO_LIMIT`/`SNAPSHOT_TAG_LIMIT`) to eliminate false-positive `HUB-SEC-016` drift, and normalized Docker Hub OAT token payloads (`id`/`label`/`resources`/`last_used_at`) in `tokenOrgService.ts`.
- **Round 2 Convergence Hardening (`MEDIUM` Wave):**
  - Enforced strict UTF-8 byte ceiling (`Buffer.byteLength <= maxBytes`) and surrogate-pair safety in `capErrorEnvelope` (`outputEnvelope.ts`), always cancelled redirect response bodies before `resolveNextRedirect` throws (`ssrfGuard.ts`), and rejected tampered in-memory portable Safe Mode payloads (`SAFE_PLAN_INVALID`) alongside locale-invariant UTF-16 sorting (`compareCodeUnits`) in `safeMode.ts`, `snapshotHelper.ts`, and `complianceService.ts`.
  - Forwarded `baseline_file` and `ed25519_public_key_file` through `exportComplianceSarif`, CLI `audit --sarif` / `export-compliance`, and MCP `hub_export_compliance_sarif` so `HUB-SEC-016` evaluates inside SARIF exports.
  - Fixed trailing-hyphen base64url JWT detection (`redactor.ts`, `fileGuard.ts`) and broadened opaque `Bearer` redaction; enforced non-empty `username` & boolean `allow_writes` in multi-account `inventory.ts`, strict RBAC `scopes` array/string checks in `http/auth.ts`, `parseBoolFlag` for `DOCKERHUB_OFFLINE` in `cli/doctor.ts`, and URL/encoding/case normalization in `assertNotRetiredEndpoint` (`endpoints.ts`).
  - Trimmed `targetDigest` before rollback comparisons in `verifyOps11xDigest`, audited both PATs and org OATs plus never-used stale tokens (`HUB-SEC-012`) and userinfo/extended-query webhooks (`HUB-SEC-007`), and routed `OciClient.maybeFetchConfig` through OCI 401/429/circuit-breaker resilience with fail-soft degradation.
  - Hardened `scripts/smoke-npmjs-install.sh` (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--read-only`/`--init`, extra-arg & tarball checks, HTTP `401`/JSON-RPC/`/metrics` assertions), masked `.env*` in `publish_mcp_registry` (`scripts/publicar-mcp.sh`), added `accounts.yml`/`rbac.yml`/`safe-plan-journal.json` to `.gitignore`, eliminated live public IP egress from `coverageEdges.test.ts`, tightened runtime dependency boundary checks in `trimodalInvariants.test.ts`, and synchronized `specs/`, `TESTING.{md,es.md}`, `ROADMAP.{md,es.md}`, and `AGENTS.md`.
- **Round 3 Polish (`MEDIUM` + `LOW` Convergence):** Normalized backslashes in `assertNotRetiredEndpoint` (`endpoints.ts`), eliminated `(-Infinity)-(-Infinity)=NaN` undated-tag sorting & remaining `localeCompare` calls (`guardrails.ts`, `pruneService.ts`, `tagService.ts`), type-checked all remaining YAML inventory scalars/objects (`inventory.ts`), aligned `executeDirectHop` `AbortSignal.any` signal composition (`ssrfGuard.ts`), wired CLI test `env` on `CliRuntimeDeps` with negative wrong-Ed25519-key SARIF proofs (`convergenceHardeningR2.test.ts`), and synchronized shifted Conformance Matrix anchors.

### Added
- Deterministic L14 Property-Based, Metamorphic, Stateful MBT & Bounded Fuzzing suite (`tests/unit/propertyAndFuzz.test.ts`), Round 1–3 convergence hardening suites (`tests/unit/convergenceHardeningR1.test.ts`, `tests/unit/convergenceHardeningR2.test.ts`), MCP `outputSchema`/annotations/webhook redaction contract assertions, and expanded Stryker mutation coverage (`27` critical modules).

## [1.1.0] - 2026-12-27

### Added
- **Anti-SSRF DNS Pinning & Full IPv4/IPv6 Range Protection (`REQ-028`):**
  - Added pure 128-bit BigInt IPv4/IPv6 classification and CIDR matcher (`src/security/ipRange.ts`) blocking private, loopback, link-local, RFC 5737 TEST-NET, RFC 3849 doc prefix, NAT64 (`64:ff9b::/96`), IPv4-compatible, and URL-normalized IPv4-mapped IPv6 (`::ffff:7f00:1` / `::ffff:127.0.0.1`) addresses.
  - Integrated `undici.Agent` with validating `connect.lookup` (`createSsrfSafeAgent`) in `src/security/ssrfGuard.ts` to eliminate TOCTOU DNS rebinding, stripped `Authorization`/`Cookie` headers on cross-origin redirects (`307` OCI → blob CDN), and replaced buffered reads with streaming `ReadableStream` byte-cap enforcement.
- **Streamable HTTP File Confinement & Anti-Batch Guard (`REQ-027`):**
  - Added `src/security/pathConfinement.ts` enforcing `DOCKERHUB_DATA_DIR` confinement (fail-closed if unset over HTTP) and `dockerhub:mutate`/`dockerhub:admin` scope for local file writes (`hub_export_compliance_sarif`, `hub_diff_namespace_state` with `save_snapshot_path`).
  - Rejected JSON-RPC batch arrays with `400 Bad Request` on `POST /mcp`, persisted `AccountBundle` state (`sharedBundles`) across HTTP requests so `/metrics`, JWT single-flight, and circuit breakers retain live state, normalized Prometheus route labels, and added `handleRequestSafe` 500 error boundary.
- **Cross-Process Safe Mode CLI & Symlink Entrypoint (`REQ-029`):**
  - Added persistent `chmod 0600` anti-replay journal (`src/security/safePlanJournal.ts`, `DOCKERHUB_PLAN_JOURNAL_FILE`) with TTL eviction, portable HMAC plan verification (`verifyAndConsumePortable`), the 13th CLI subcommand `plan execute <plan-file>`, and testable symlink-safe CLI entrypoint (`src/cli/entry.ts` using `fs.realpathSync` + non-TTY `serve` pipe detection).
- **Real-World Integration, Script & L13 Trimodal Verification Suites (`REQ-030`):**
  - Added `tests/integration/cliSubprocessReal.test.ts` (real symlink bin, live HTTP server + `SIGTERM`, non-TTY stdio pipe, cross-process Safe Mode + anti-replay, moved SARIF `sha256sum -c`), `tests/integration/networkRealWorld.test.ts` (real TCP timeout abort, cross-origin `307` CDN auth-strip, `Transfer-Encoding: chunked` cap, `undici.Agent` DNS rebinding block), `tests/integration/scriptsAndInfra.test.ts`, and `tests/unit/trimodalInvariants.test.ts` (L13 Virgin/Nominal/Degraded + zero `devDependencies` in `dist/`).
  - Included `src/index.ts` in `>= 95%` per-file coverage enforcement and expanded Stryker mutation testing to 21 critical modules.

### Fixed
- **Docker Hub API v2 & OCI Registry v2 Fidelity:**
  - Resolved multi-arch OCI child manifest configs (`linux/amd64` preferred) in `OciClient.inspectManifest` so `HUB-SEC-009` evaluates accurately on multi-arch images; added `401` single retry, `429 Retry-After` backoff, and `CircuitBreaker` to `OciClient`.
  - Connected OAT endpoints (`/v2/orgs/{org}/access-tokens[/{id}]`) via optional `org` parameter, paginated webhooks/org groups/members/audit logs (`logs` pagination), hydrated missing `full_description`/`immutable_tags_settings` in `postureService.ts`, and added `p.variant` support in `verifyOps11xDigest`.
  - Fixed `HUB-SEC-015` per-account isolation, replaced spoofable `drift_detected` boolean in `HUB-SEC-016` with cryptographically verified `baseline_file` (SHA-256 + optional Ed25519 signature), and switched `.sha256` sidecars to portable `path.basename`.
  - Fixed `pruneService.ts` D8 shared-digest ordering bug and fail-safe handling of newly pushed tags with `tag_last_pulled: null`; prioritized release tags in `computeNMinus1Digest`; removed hardcoded `'active-session-pat'` literal from `D7` (using configured UUID / JWT `jti` / `is_current_session`).
  - Hardened `validateSafeRegex` (blocking lookbehinds and quantified alternations while allowing lazy quantifiers), `outputEnvelope.ts` exact UTF-8 byte cap `<= maxBytes`, `DualRateLimiter` stale bucket eviction, JWT `nbf` + key-type mismatch handling, RBAC YAML cleartext secret rejection, `hub_delete_tag_plan` strict `GUARDRAIL_BLOCKED` on D2/D3, and CLI fail-closed validation on invalid flags/targets/exit `5` on `audit --sarif` failures.
  - Wired `dockerhub://endpoints-catalog` directly to `schemas/dockerhub-endpoints-v2.json` and removed orphan `'docs'` SSRF purpose.
- **Scripts, CI, Specs & Bilingual Documentation:**
  - Delegated `Makefile` and `lefthook.yml` to `./scripts/qa.sh`, lowered `NODE_OPTIONS` to `--max-old-space-size=3072` inside 4g containers, replaced `source .env` in `scripts/publicar-mcp.sh` with a `0600`-checked safe parser, required clean `main` for live publish, upgraded `scripts/smoke-npmjs-install.sh` to test real symlink execution + Streamable HTTP, and synchronized FINOS CALM 1.2 (`7` nodes, `6` relationships, `7` controls), EARS specs (`REQ-001..REQ-030`), and EN/ES documentation.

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
