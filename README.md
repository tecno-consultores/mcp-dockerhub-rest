<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

**Zero-trust standalone Model Context Protocol (MCP) server and agent-first CLI for Docker Hub REST API v2 & OCI Registry v2 — part of the Ops-11X Sovereign Infrastructure & Tooling Family.**

- **Repository:** [`tecno-consultores/mcp-dockerhub-rest`](https://github.com/tecno-consultores/mcp-dockerhub-rest) · **License:** `MIT`
- **Target Registries:** npmjs [`@sinfallas/mcp-dockerhub-rest`](https://www.npmjs.com/package/@sinfallas/mcp-dockerhub-rest) · Official MCP Registry [`io.github.tecno-consultores/mcp-dockerhub-rest`](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-dockerhub-rest) (`npmjs`-only distribution via local sovereign `scripts/publicar-mcp.sh`)
- **Governance Tier:** **QA-11X Enterprise** (`.qa-11x.json` v3 · FINOS CALM 1.2 · EARS Spec-Driven Development)
- **Status:** `Wave 0` — Specifications & Enterprise Governance Complete (`specs/`, `Status: DRAFT` pending review before Wave 1 implementation)

---

## Positioning Inside Ops-11X

`@sinfallas/mcp-dockerhub-rest` fills the **Container Registry & Image Lifecycle Governance** pillar inside Ops-11X alongside [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest), [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest), and [`@sinfallas/mcp-nginx-proxy-manager`](https://github.com/tecno-consultores/mcp-nginx-proxy-manager) — with **zero `/var/run/docker.sock` mounts, zero SSH, read-only default (`sre-ro`), and Hybrid Safe Mode HMAC plans**.

## Key Capabilities Designed for v1 (`specs/`)

- **Dual Native Client:** Docker Hub REST API v2 (`https://hub.docker.com/v2/namespaces/...`, `POST /v2/auth/token`) + Docker Hub OCI Registry v2 (`auth.docker.io` / `registry-1.docker.io`) for exact `@sha256:` digests, multi-arch index inspection, config/labels/attestations, and `RateLimit-*` pull quota telemetry.
- **Full Practical v1 Toolset (`36` curated MCP tools across `4` profiles + CLI `--json`):** Repositories CRUD/metadata/README/privacy, Tags listing/inspection/deletion, policy-based **Safe Pruning** (`keep-last`, `older-than`, regex, `--dry-run`), Immutable Tags governance, Webhooks management, Collaborators/Groups/Teams, PAT/OAT inventory & lifecycle, Public Search, Audit Logs, and SecOps/Ops-11X posture audits (`HUB-SEC-001..016` + `0600` SARIF 2.1.0 + `N-1` rollback digest verification).
- **Layered `D1`–`D8` Guardrails & Hybrid Safe Mode:** Read-only default (`DOCKERHUB_ALLOW_WRITES=false`), automatic protection of `latest`, immutable tags, SemVer release tags, `N-1` rollback digests (`OPS-BACKUP-BEFORE-MUTATE-01`), non-overridable self-token protection (`D7`), opt-in latches for repository deletion and token/org mutations, and HMAC-SHA256 signed plans (`TTL <= 300s`).
- **Retired API Prevention:** Explicitly avoids retired Docker Hub Image Management routes removed in December 2023 (`/delete-images`, `/images-summary`, `/repositories/{repo}/images`).

## Specification Suite (`specs/`)

1. [specs/mcp-dockerhub-rest-v1-core.spec.md](specs/mcp-dockerhub-rest-v1-core.spec.md) — Canonical EARS Requirements (`SPEC-MCP-DOCKERHUB-V1-CORE`, `REQ-001`..`REQ-026`) & Conformance Matrix.
2. [specs/02-dockerhub-api-coverage-and-tools.md](specs/02-dockerhub-api-coverage-and-tools.md) — Full Docker Hub API v2 + OCI Registry v2 Endpoint Mapping, Retired Routes, 36 MCP Tools, 4 Profiles, Resources, Prompts & CLI Subcommands.
3. [specs/03-architecture-and-modules.md](specs/03-architecture-and-modules.md) — Modular Clean-Room TypeScript Architecture (`Node >= 20.19.0`), Auth/Token Lifecycle, Rate-Limit Budget, Circuit Breaker, Pagination & Compact Envelopes.
4. [specs/04-security-guardrails-and-ops11x.md](specs/04-security-guardrails-and-ops11x.md) — `D1`–`D8` Guardrails, Hybrid Safe Mode HMAC Planner, `SEC-06`/`SEC-10` Redaction, `HUB-SEC-001..016` Audit Rules, SARIF 2.1.0 & Ops-11X Contracts.
5. [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md) — Rule Zero Enterprise QA Strategy, Fake Docker Hub + OCI Harness, Stryker Mutation, Streamable HTTP & Ground-Truth Lab Plan.

## Governance Documents

- [AGENTS.md](AGENTS.md) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) · [TESTING.md](TESTING.md) · [SECURITY.md](SECURITY.md) · [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [FINOS CALM Architecture](architecture/mcp-dockerhub-rest.calm.json)
