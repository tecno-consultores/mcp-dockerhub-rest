<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Living Roadmap — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

## Active & Planned Milestones

| Milestone | Wave Name | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **Milestone 0** | Wave 0 (`v0.1.0-spec`) — Enterprise Governance & EARS Specifications | P0 | 🚧 In Progress | 66% |
| **Milestone 1** | Wave 1 (`v0.1.0`) — Foundation, Security Core & Dual Hub/OCI Client | P1 | ⏳ Pending | 0% |
| **Milestone 2** | Wave 2 (`v0.2.0`) — Guardrails `D1`–`D8`, Hybrid Safe Mode, 36 Tools & SecOps | P1 | ⏳ Pending | 0% |
| **Milestone 3** | Wave 3 (`v1.0.0` GA) — Hardened Streamable HTTP, CLI, Lab & Publishing | P2 | ⏳ Pending | 0% |

## Milestone 0: Wave 0 (`v0.1.0-spec`) — Enterprise Governance & EARS Specifications *(In Progress — Ready for Operator Review)*
- [x] Repository bootstrap (`tecno-consultores/mcp-dockerhub-rest`, MIT), QA-11X Enterprise governance (`.qa-11x.json` v3, `AGENTS.md`, FINOS CALM 1.2, ADR-0001, `CODEOWNERS`, layer boundaries).
- [x] Complete Docker Hub API v2 + OCI Registry v2 specification suite in `specs/` (`SPEC-MCP-DOCKERHUB-V1-CORE`, `REQ-001`..`REQ-026`, `Status: DRAFT`).
- [ ] Operator design ratification (`Status: DRAFT -> APPROVED`) to unlock Wave 1 implementation.

## Milestone 1: Wave 1 (`v0.1.0`) — Foundation, Security Core & Dual Hub/OCI Client *(Planned)*
- [ ] TypeScript strict scaffold (`Node >= 20.19.0`), Rule Zero non-root Docker QA harness (`Makefile`, `docker-compose.qa.yml`, ESLint, Vitest, Stryker, Trivy).
- [ ] Split-credential single/multi-account config (`0600` YAML/JSON `*_env`), `fileGuard`, strict validators, fail-closed `SEC-06`/`SEC-10` redactor, SSRF/allowlist guard, and per-account circuit breaker.
- [ ] Adaptive Docker Hub REST API v2 client (`POST /v2/auth/token`, single-flight JWT refresh, `X-RateLimit-*` + `429 Retry-After` backoff, automatic pagination) + OCI Registry v2 client (`auth.docker.io` / `registry-1.docker.io` manifests, digests, multi-arch index, `RateLimit-*` pull telemetry) + `FakeDockerHubServer` test harness (`>= 95%` per-file coverage).

## Milestone 2: Wave 2 (`v0.2.0`) — Guardrails `D1`–`D8`, Hybrid Safe Mode, 36 MCP Tools & Ops-11X SecOps *(Planned)*
- [ ] Layered `D1`–`D8` guardrails (`latest`, SemVer, immutable tags, `N-1` rollback digest protection, non-overridable `D7` self-token lock, opt-in latches for repo delete & token/org writes) + HMAC-SHA256 Hybrid Safe Mode planner (`TTL <= 300s`).
- [ ] 36 curated MCP tools across 4 scoped profiles (`sre-ro` default, `release-ops`, `admin-ops`, `full`) with dual `content` + `structuredContent` envelopes, MCP annotations, `dockerhub://` resources, and `sop_*` prompts verified over real MCP SDK `InMemoryTransport`.
- [ ] Policy-driven `hub_prune_tags_plan` / `hub_execute_safe_plan`, `HUB-SEC-001..016` posture auditor, `hub_verify_ops11x_digest` (`N-1` + non-synthetic `@sha256:`), canonical drift snapshots (SHA-256/Ed25519), and `0600` SARIF 2.1.0 exporter.

## Milestone 3: Wave 3 (`v1.0.0` GA) — Hardened Streamable HTTP, Agent-First CLI, Live Verification & Publishing *(Planned)*
- [ ] Hardened Stateless Streamable HTTP (`POST /mcp`, Static Bearer / `0600` RBAC YAML / local `ES256`–`RS256` JWT, OWASP OSHP headers, Host/CIDR allowlists, `/healthz`, Prometheus `/metrics`, `0600` NDJSON audit log).
- [ ] Full agent-first CLI (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `repo`, `tag`, `prune`, `audit`, `upgrade`, `completion`) with `QA-CLI-TTY-01` anti-hang and `--json` / `--quiet-ok`.
- [ ] Stryker `MSI >= 80%`, Trivy `0` HIGH/CRITICAL, `package.json` (`mcpName`) + `server.json` (`io.github.tecno-consultores/mcp-dockerhub-rest`, `description <= 100` chars) manifest parity (`schemaDrift.test.ts`), local non-root Docker `scripts/publicar-mcp.sh` (`--dry-run` / `--registry`) + `scripts/smoke-npmjs-install.sh`, dedicated `mcp-dockerhub-lab` Ground-Truth Lab, and `docs-11x/propuestas/` handoff proposal.
