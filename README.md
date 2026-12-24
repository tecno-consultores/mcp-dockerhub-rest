<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

**Zero-trust standalone Model Context Protocol (MCP) server and agent-first CLI for Docker Hub REST API v2 & OCI Registry v2 — part of the Ops-11X Sovereign Infrastructure & Tooling Family.**

- **Repository:** [`tecno-consultores/mcp-dockerhub-rest`](https://github.com/tecno-consultores/mcp-dockerhub-rest) · **License:** `MIT`
- **Package & Registry:** npmjs [`@sinfallas/mcp-dockerhub-rest`](https://www.npmjs.com/package/@sinfallas/mcp-dockerhub-rest) · Official MCP Registry [`io.github.tecno-consultores/mcp-dockerhub-rest`](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-dockerhub-rest)
- **Governance Tier:** **QA-11X Enterprise** (`.qa-11x.json` v3 · FINOS CALM 1.2 · EARS Spec-Driven Development `26/26 PASS`)
- **Status:** `v1.0.0` GA — Full implementation certified (`99.91%` line coverage, `84.14%` Stryker MSI, `0` HIGH/CRITICAL Trivy/`pnpm audit`)

---

## Positioning Inside Ops-11X

`@sinfallas/mcp-dockerhub-rest` fills the **Container Registry & Image Lifecycle Governance** pillar inside Ops-11X alongside [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest), [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest), and [`@sinfallas/mcp-nginx-proxy-manager`](https://github.com/tecno-consultores/mcp-nginx-proxy-manager) — with **zero `/var/run/docker.sock` mounts, zero SSH, HTTPS `:443`-only egress, read-only default (`sre-ro`), and HMAC-SHA256 Hybrid Safe Mode plans**.

## Key Capabilities (`v1.0.0`)

- **Dual Native Client:** Docker Hub REST API v2 (`https://hub.docker.com/v2/namespaces/...`, single-flight `POST /v2/auth/token`, `X-RateLimit-*` + `429 Retry-After` backoff, per-account circuit breaker, bounded pagination) + Docker Hub OCI Registry v2 (`auth.docker.io` / `registry-1.docker.io`) for exact `@sha256:` digests, multi-arch index inspection, config/labels/attestations, and `RateLimit-*` pull telemetry.
- **36 Curated MCP Tools in 4 Profiles + 4 Resources + 4 Prompts:**
  - `sre-ro` *(default, 19 read-only tools)* · `release-ops` *(28 tools)* · `admin-ops` *(35 tools)* · `full` *(36 tools)*.
  - Resources: `dockerhub://accounts`, `dockerhub://profiles`, `dockerhub://rate-limits`, `dockerhub://guardrails`.
  - Prompts (`SEC-17` sanitized): `sop_safe_tag_prune`, `sop_release_digest_verification`, `sop_security_posture_audit`, `sop_token_rotation_checklist`.
- **Layered `D1`–`D8` Guardrails & Hybrid Safe Mode:** Starts read-only (`DOCKERHUB_ALLOW_WRITES=false`). Automatically protects `latest`, immutable tags, SemVer tags, `N-1` rollback digests (`OPS-BACKUP-BEFORE-MUTATE-01`), non-overridable self-token protection (`D7`), opt-in latches for repo deletion (`D5`) and token/org writes (`D6`), and HMAC-SHA256 signed plans (`TTL <= 300s`, `timingSafeEqual`, anti-replay).
- **SecOps & Ops-11X Integration:** Deterministic `HUB-SEC-001..016` posture engine (zero hardcoded `PASS`), `hub_verify_ops11x_digest` (`OPS-IMG-SYNTHETIC-DIGEST` + `N-1`), SHA-256/Ed25519 `0600` drift snapshots, and `0600` SARIF 2.1.0 + `.sha256` exports.
- **Hardened Stateless Streamable HTTP & 12-Subcommand CLI:** Fail-closed Bearer/RBAC/JWT auth, Host/CIDR allowlists, 6 OWASP OSHP headers, `/healthz`, Prometheus `/metrics`, `0600` NDJSON audit log, and agent-first CLI (`--json`, `--quiet-ok <= 512 B`, `QA-CLI-TTY-01` anti-hang, exit `6` on cleartext secret flags).
- **Retired API Prevention:** Permanently blocks retired Dec-2023 Docker Hub Image Management routes locally (`RETIRED_ENDPOINT_FORBIDDEN`) with zero egress.

## Quickstart

### 1. MCP Client Configuration (`stdio`, default read-only `sre-ro`)

```json
{
  "mcpServers": {
    "dockerhub-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-dockerhub-rest", "serve", "--stdio"],
      "env": {
        "DOCKERHUB_USERNAME": "your-user-or-org",
        "DOCKERHUB_TOKEN": "<your-dockerhub-pat-or-oat>",
        "DOCKERHUB_PROFILE": "sre-ro",
        "DOCKERHUB_ALLOW_WRITES": "false"
      }
    }
  }
}
```

### 2. Agent-First CLI Examples

```bash
# Print MCP config or scaffold a chmod 0600 multi-account inventory (*_env refs only)
npx -y @sinfallas/mcp-dockerhub-rest mcp-config --client antigravity
npx -y @sinfallas/mcp-dockerhub-rest init-inventory --output ~/.config/mcp-dockerhub-rest/accounts.yaml

# Local diagnostics, posture audit, and 0600 SARIF 2.1.0 export
npx -y @sinfallas/mcp-dockerhub-rest doctor --offline --json
npx -y @sinfallas/mcp-dockerhub-rest audit my-org --json
npx -y @sinfallas/mcp-dockerhub-rest export-compliance my-org --out ./dockerhub-posture.sarif --quiet-ok

# Hardened Stateless Streamable HTTP (requires MCP_HTTP_TOKEN >= 32 chars, RBAC YAML 0600, or JWT key 0600)
MCP_HTTP_TOKEN="<32+-char-random-secret>" npx -y @sinfallas/mcp-dockerhub-rest serve --transport http --host 127.0.0.1 --port 3000
```

## Specification & Governance Documents

- **Specs (`specs/`):** [Core EARS Spec (`REQ-001`..`REQ-026`, 26/26 PASS)](specs/mcp-dockerhub-rest-v1-core.spec.md) · [API & 36-Tool Catalog](specs/02-dockerhub-api-coverage-and-tools.md) · [Architecture](specs/03-architecture-and-modules.md) · [Guardrails & SecOps](specs/04-security-guardrails-and-ops11x.md) · [QA Pyramid & Lab](specs/05-qa-11x-test-pyramid-and-lab.md)
- **Governance:** [AGENTS.md](AGENTS.md) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) · [TESTING.md](TESTING.md) · [SECURITY.md](SECURITY.md) · [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [FINOS CALM Architecture](architecture/mcp-dockerhub-rest.calm.json)
