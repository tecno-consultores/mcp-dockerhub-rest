<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

**Zero-trust standalone Model Context Protocol (MCP) server and agent-first CLI for Docker Hub REST API v2 & OCI Registry v2 — part of the Ops-11X Sovereign Infrastructure & Tooling Family.**

- **Repository:** [`tecno-consultores/mcp-dockerhub-rest`](https://github.com/tecno-consultores/mcp-dockerhub-rest) · **License:** `MIT`
- **Package & Registry:** npmjs [`@sinfallas/mcp-dockerhub-rest`](https://www.npmjs.com/package/@sinfallas/mcp-dockerhub-rest) · Official MCP Registry [`io.github.tecno-consultores/mcp-dockerhub-rest`](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-dockerhub-rest)
- **Governance Tier:** **QA-11X Enterprise** (`.qa-11x.json` v3 · FINOS CALM 1.2 · EARS Spec-Driven Development `33/33 PASS`)
- **Status:** `v1.3.0` — OCI v1.1 SBOM/attestation diffing (`hub_diff_sbom_attestations` + CLI `tag sbom-diff`), strictly opt-in multi-registry OCI v1.1 allowlist (`DOCKERHUB_OCI_EXTRA_REGISTRIES` with SSRF-safe Bearer realm validation), and full Enterprise certification

---

## Positioning Inside Ops-11X

`@sinfallas/mcp-dockerhub-rest` fills the **Container Registry & Image Lifecycle Governance** pillar inside Ops-11X alongside [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest), [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest), and [`@sinfallas/mcp-nginx-proxy-manager`](https://github.com/tecno-consultores/mcp-nginx-proxy-manager) — with **zero `/var/run/docker.sock` mounts, zero SSH, HTTPS `:443`-only egress, read-only default (`sre-ro`), and HMAC-SHA256 Hybrid Safe Mode plans**.

## Key Capabilities (`v1.3.0`)

- **Dual Native Client + Opt-In Multi-Registry OCI v1.1:** Docker Hub REST API v2 (`https://hub.docker.com/v2/namespaces/...`, single-flight `POST /v2/auth/token`, `X-RateLimit-*` + `429 Retry-After` backoff, per-account circuit breaker, bounded pagination, PAT + OAT support) + OCI Distribution v2/v1.1 (`auth.docker.io` / `registry-1.docker.io` + signed blob CDNs with cross-origin `Authorization` stripping on `307`, multi-arch child config resolution, Referrers API + OCI 1.1 `sha256-<hex>` tag fallback, `401`/`429`/circuit breaker resilience, and strictly opt-in `DOCKERHUB_OCI_EXTRA_REGISTRIES` for GHCR/Zot/Harbor with SSRF-safe `WWW-Authenticate` Bearer realm validation; empty by default).
- **37 Curated MCP Tools in 4 Profiles + 4 Resources + 4 Prompts:**
  - `sre-ro` *(default, 20 read-only tools incl. `hub_diff_sbom_attestations`)* · `release-ops` *(29 tools)* · `admin-ops` *(36 tools)* · `full` *(37 tools)*.
  - Resources: `dockerhub://accounts`, `dockerhub://guardrails`, `dockerhub://endpoints-catalog`, `dockerhub://rate-limits`.
  - Prompts (`SEC-17` sanitized): `sop_safe_tag_pruning`, `sop_ops11x_release_gate`, `sop_repository_hardening`, `sop_token_rotation_audit`.
- **Layered `D1`–`D8` Guardrails & Cross-Process Hybrid Safe Mode:** Starts read-only (`DOCKERHUB_ALLOW_WRITES=false`). Automatically protects `latest`, immutable tags, SemVer tags, `N-1` rollback digests (`OPS-BACKUP-BEFORE-MUTATE-01`), non-overridable self-token protection (`D7`), opt-in latches for repo deletion (`D5`) and token/org writes (`D6`), and HMAC-SHA256 signed plans (`TTL <= 300s`, `timingSafeEqual`, portable verification via `DOCKERHUB_PLAN_SIGNING_SECRET` + persistent `0600` anti-replay journal `DOCKERHUB_PLAN_JOURNAL_FILE`).
- **SecOps & Ops-11X Integration:** Deterministic `HUB-SEC-001..016` posture engine (zero hardcoded `PASS`, verified `baseline_file` SHA-256/Ed25519 drift), `hub_verify_ops11x_digest` (`OPS-IMG-SYNTHETIC-DIGEST` + `N-1` + platform variants), and `0600` SARIF 2.1.0 + portable `.sha256` exports.
- **Hardened Stateless Streamable HTTP & 13-Subcommand CLI:** Fail-closed Bearer/RBAC/JWT (`nbf`) auth, Host + IPv4/IPv6 CIDR allowlists, 6 OWASP OSHP headers, JSON-RPC batch `400` rejection, persistent server-level telemetry/circuit-breaker bundles, `DOCKERHUB_DATA_DIR` file confinement, `/healthz`, Prometheus `/metrics`, `0600` NDJSON audit log, and symlink-safe agent-first CLI (`plan execute`, `--json`, `--quiet-ok <= 512 B`, `QA-CLI-TTY-01` anti-hang, exit `6` on cleartext secret flags).
- **Anti-SSRF & Retired API Prevention:** `undici.Agent` DNS-pinning blocks TOCTOU DNS rebinding, IPv4/IPv6 private/reserved/TEST-NET/NAT64/mapped ranges, streaming chunked body overflow, and retired Dec-2023 Docker Hub Image Management routes (`RETIRED_ENDPOINT_FORBIDDEN`).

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

# Cross-process Safe Mode CLI workflow (shared DOCKERHUB_PLAN_SIGNING_SECRET + 0600 anti-replay journal)
npx -y @sinfallas/mcp-dockerhub-rest prune my-org/webapp --keep-last 3 --older-than 30 --json > plan.json && chmod 600 plan.json
npx -y @sinfallas/mcp-dockerhub-rest plan execute plan.json --json

# Hardened Stateless Streamable HTTP (DOCKERHUB_DATA_DIR confines local SARIF/snapshot I/O)
MCP_HTTP_TOKEN="<32+-char-random-secret>" DOCKERHUB_DATA_DIR="/var/lib/mcp-dockerhub" \
  npx -y @sinfallas/mcp-dockerhub-rest serve --transport http --host 127.0.0.1 --port 3000
```

## Specification & Governance Documents

- **Specs (`specs/`):** [Core EARS Spec (`REQ-001`..`REQ-030`, 30/30 PASS)](specs/mcp-dockerhub-rest-v1-core.spec.md) · [v1.3.0 SBOM & Opt-In Multi-Registry Spec (`REQ-031`..`REQ-033`, 3/3 PASS)](specs/v130-sbom-diff-and-oci-optin.spec.md) · [API & 37-Tool Catalog](specs/02-dockerhub-api-coverage-and-tools.md) · [Architecture](specs/03-architecture-and-modules.md) · [Guardrails & SecOps](specs/04-security-guardrails-and-ops11x.md) · [QA Pyramid & Lab](specs/05-qa-11x-test-pyramid-and-lab.md)
- **Governance:** [AGENTS.md](AGENTS.md) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) · [TESTING.md](TESTING.md) · [SECURITY.md](SECURITY.md) · [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [FINOS CALM Architecture](architecture/mcp-dockerhub-rest.calm.json)
