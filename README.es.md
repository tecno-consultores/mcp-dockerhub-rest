<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](README.md) · **Español**

**Servidor Model Context Protocol (MCP) independiente zero-trust y CLI *agent-first* para la API REST v2 de Docker Hub y el Registry OCI v2 — parte de la familia Ops-11X de Infraestructura Soberana y Herramientas.**

- **Repositorio:** [`tecno-consultores/mcp-dockerhub-rest`](https://github.com/tecno-consultores/mcp-dockerhub-rest) · **Licencia:** `MIT`
- **Paquete y Registro:** npmjs [`@sinfallas/mcp-dockerhub-rest`](https://www.npmjs.com/package/@sinfallas/mcp-dockerhub-rest) · Official MCP Registry [`io.github.tecno-consultores/mcp-dockerhub-rest`](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-dockerhub-rest)
- **Nivel de Gobernanza:** **QA-11X Enterprise** (`.qa-11x.json` v3 · FINOS CALM 1.2 · Desarrollo Guiado por Especificaciones EARS `33/33 PASS`)
- **Estado:** `v1.3.0` — Comparación de SBOM/attestations OCI v1.1 (`hub_diff_sbom_attestations` + CLI `tag sbom-diff`), allowlist multi-registry OCI v1.1 estrictamente opt-in (`DOCKERHUB_OCI_EXTRA_REGISTRIES` con validación anti-SSRF del realm Bearer) y certificación Enterprise completa

---

## Posicionamiento en Ops-11X

`@sinfallas/mcp-dockerhub-rest` cubre el pilar de **Gobernanza de Registros de Contenedores y Ciclo de Vida de Imágenes** dentro de Ops-11X junto a [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest), [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest) y [`@sinfallas/mcp-nginx-proxy-manager`](https://github.com/tecno-consultores/mcp-nginx-proxy-manager) — con **cero montaje de `/var/run/docker.sock`, cero SSH, tráfico saliente solo HTTPS `:443`, modo solo lectura por defecto (`sre-ro`) y Hybrid Safe Mode con planes firmados HMAC-SHA256**.

## Capacidades Clave (`v1.3.0`)

- **Cliente Dual Nativo + Multi-Registry OCI v1.1 Opt-In:** Docker Hub API REST v2 (`https://hub.docker.com/v2/namespaces/...`, `POST /v2/auth/token` single-flight, backoff `X-RateLimit-*` + `429 Retry-After`, *circuit breaker* por cuenta, paginación acotada, soporte PAT y OAT) + OCI Distribution v2/v1.1 (`auth.docker.io` / `registry-1.docker.io` + CDNs firmadas con eliminación de `Authorization` en `307`, resolución de config en índices multi-arch, API Referrers + fallback OCI 1.1 `sha256-<hex>`, resiliencia `401`/`429`/circuit breaker y `DOCKERHUB_OCI_EXTRA_REGISTRIES` estrictamente opt-in para GHCR/Zot/Harbor con validación anti-SSRF del realm Bearer; vacío por defecto).
- **37 Herramientas MCP en 4 Perfiles + 4 Recursos + 4 Prompts:**
  - `sre-ro` *(por defecto, 20 herramientas solo lectura incl. `hub_diff_sbom_attestations`)* · `release-ops` *(29)* · `admin-ops` *(36)* · `full` *(37)*.
  - Recursos: `dockerhub://accounts`, `dockerhub://guardrails`, `dockerhub://endpoints-catalog`, `dockerhub://rate-limits`.
  - Prompts sanitizados (`SEC-17`): `sop_safe_tag_pruning`, `sop_ops11x_release_gate`, `sop_repository_hardening`, `sop_token_rotation_audit`.
- **Guardrails `D1`–`D8` y Hybrid Safe Mode Cross-Process:** Arranca en solo lectura (`DOCKERHUB_ALLOW_WRITES=false`). Protege automáticamente `latest`, tags inmutables, tags SemVer, digests de rollback `N-1` (`OPS-BACKUP-BEFORE-MUTATE-01`), bloqueo no anulable contra auto-revocación del token activo (`D7`), cerrojos opt-in para borrado de repos (`D5`) y mutaciones de tokens/orgs (`D6`), y planes firmados HMAC-SHA256 (`TTL <= 300s`, `timingSafeEqual`, verificación portable vía `DOCKERHUB_PLAN_SIGNING_SECRET` + diario persistente `0600` `DOCKERHUB_PLAN_JOURNAL_FILE`).
- **SecOps e Integración Ops-11X:** Motor determinista `HUB-SEC-001..016` (sin `PASS` hardcodeados, *drift* real verificado vía `baseline_file` SHA-256/Ed25519), `hub_verify_ops11x_digest` (`OPS-IMG-SYNTHETIC-DIGEST` + `N-1` + variantes de plataforma) y exportación SARIF 2.1.0 `0600` + `.sha256` portable.
- **HTTP Streamable Endurecido y CLI de 13 Subcomandos:** Auth fail-closed Bearer/RBAC/JWT (`nbf`), allowlists Host + CIDR IPv4/IPv6, 6 cabeceras OWASP OSHP, rechazo `400` a JSON-RPC batch, `AccountBundle` persistentes para `/metrics` y *circuit breaker*, confinamiento `DOCKERHUB_DATA_DIR`, `/healthz`, `/metrics` Prometheus, auditoría NDJSON `0600` y CLI compatible con symlinks (`plan execute`, `--json`, `--quiet-ok <= 512 B`, anti-bloqueo `QA-CLI-TTY-01`, salida `6` ante flags con secretos).
- **Anti-SSRF y Bloqueo de Endpoints Retirados:** *DNS pinning* con `undici.Agent` contra *DNS rebinding* TOCTOU, bloqueo IPv4/IPv6 privado/TEST-NET/NAT64/mapped, tope streaming *chunked* y bloqueo local de rutas retiradas de dic-2023 (`RETIRED_ENDPOINT_FORBIDDEN`).

## Inicio Rápido

### 1. Configuración de Cliente MCP (`stdio`, solo lectura `sre-ro` por defecto)

```json
{
  "mcpServers": {
    "dockerhub-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-dockerhub-rest", "serve", "--stdio"],
      "env": {
        "DOCKERHUB_USERNAME": "tu-usuario-u-org",
        "DOCKERHUB_TOKEN": "<tu-token-pat-o-oat-de-dockerhub>",
        "DOCKERHUB_PROFILE": "sre-ro",
        "DOCKERHUB_ALLOW_WRITES": "false"
      }
    }
  }
}
```

### 2. Ejemplos CLI *Agent-First*

```bash
# Generar config MCP o crear inventario multi-cuenta chmod 0600 (solo referencias *_env)
npx -y @sinfallas/mcp-dockerhub-rest mcp-config --client antigravity
npx -y @sinfallas/mcp-dockerhub-rest init-inventory --output ~/.config/mcp-dockerhub-rest/accounts.yaml

# Diagnóstico local, auditoría de postura y exportación SARIF 2.1.0 0600
npx -y @sinfallas/mcp-dockerhub-rest doctor --offline --json
npx -y @sinfallas/mcp-dockerhub-rest audit mi-org --json
npx -y @sinfallas/mcp-dockerhub-rest export-compliance mi-org --out ./dockerhub-posture.sarif --quiet-ok

# Flujo CLI Safe Mode entre procesos (DOCKERHUB_PLAN_SIGNING_SECRET + diario anti-replay 0600)
npx -y @sinfallas/mcp-dockerhub-rest prune mi-org/webapp --keep-last 3 --older-than 30 --json > plan.json && chmod 600 plan.json
npx -y @sinfallas/mcp-dockerhub-rest plan execute plan.json --json

# HTTP Streamable endurecido (DOCKERHUB_DATA_DIR confina lecturas/escrituras SARIF y snapshots)
MCP_HTTP_TOKEN="<secreto-aleatorio-32+-chars>" DOCKERHUB_DATA_DIR="/var/lib/mcp-dockerhub" \
  npx -y @sinfallas/mcp-dockerhub-rest serve --transport http --host 127.0.0.1 --port 3000
```

## Especificaciones y Gobernanza

- **Especificaciones (`specs/`):** [Spec EARS Canónica (`REQ-001`..`REQ-030`, 30/30 PASS)](specs/mcp-dockerhub-rest-v1-core.spec.md) · [Catálogo API y 36 Herramientas](specs/02-dockerhub-api-coverage-and-tools.md) · [Arquitectura](specs/03-architecture-and-modules.md) · [Guardrails y SecOps](specs/04-security-guardrails-and-ops11x.md) · [Pirámide QA y Laboratorio](specs/05-qa-11x-test-pyramid-and-lab.md)
- **Gobernanza:** [AGENTS.md](AGENTS.md) · [ROADMAP.es.md](ROADMAP.es.md) · [CHANGELOG.es.md](CHANGELOG.es.md) · [TESTING.es.md](TESTING.es.md) · [SECURITY.es.md](SECURITY.es.md) · [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [Arquitectura FINOS CALM](architecture/mcp-dockerhub-rest.calm.json)
