<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](README.md) · **Español**

**Servidor Model Context Protocol (MCP) independiente zero-trust y CLI *agent-first* para la API REST v2 de Docker Hub y el Registry OCI v2 — parte de la familia Ops-11X de Infraestructura Soberana y Herramientas.**

- **Repositorio:** [`tecno-consultores/mcp-dockerhub-rest`](https://github.com/tecno-consultores/mcp-dockerhub-rest) · **Licencia:** `MIT`
- **Paquete y Registro:** npmjs [`@sinfallas/mcp-dockerhub-rest`](https://www.npmjs.com/package/@sinfallas/mcp-dockerhub-rest) · Official MCP Registry [`io.github.tecno-consultores/mcp-dockerhub-rest`](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-dockerhub-rest)
- **Nivel de Gobernanza:** **QA-11X Enterprise** (`.qa-11x.json` v3 · FINOS CALM 1.2 · Desarrollo Guiado por Especificaciones EARS `26/26 PASS`)
- **Estado:** `v1.0.0` GA — Implementación completa certificada (`99.91%` cobertura de líneas, `84.14%` Stryker MSI, `0` hallazgos HIGH/CRITICAL en Trivy/`pnpm audit`)

---

## Posicionamiento en Ops-11X

`@sinfallas/mcp-dockerhub-rest` cubre el pilar de **Gobernanza de Registros de Contenedores y Ciclo de Vida de Imágenes** dentro de Ops-11X junto a `mcp-proxmox-rest`, `mcp-mikrotik-rest` y `mcp-nginx-proxy-manager` — con **cero montaje de `/var/run/docker.sock`, cero SSH, tráfico saliente solo HTTPS `:443`, modo solo lectura por defecto (`sre-ro`) y Hybrid Safe Mode con planes firmados HMAC-SHA256**.

## Capacidades Clave (`v1.0.0`)

- **Cliente Dual Nativo:** Docker Hub API REST v2 (`https://hub.docker.com/v2/namespaces/...`, `POST /v2/auth/token` single-flight, backoff `X-RateLimit-*` + `429 Retry-After`, *circuit breaker* por cuenta, paginación acotada) + Registry OCI v2 (`auth.docker.io` / `registry-1.docker.io`) para digests `@sha256:` exactos, índices multi-arquitectura, etiquetas/config/attestations y cuotas `RateLimit-*`.
- **36 Herramientas MCP en 4 Perfiles + 4 Recursos + 4 Prompts:**
  - `sre-ro` *(por defecto, 19 herramientas solo lectura)* · `release-ops` *(28)* · `admin-ops` *(35)* · `full` *(36)*.
  - Recursos: `dockerhub://accounts`, `dockerhub://profiles`, `dockerhub://rate-limits`, `dockerhub://guardrails`.
  - Prompts sanitizados (`SEC-17`): `sop_safe_tag_prune`, `sop_release_digest_verification`, `sop_security_posture_audit`, `sop_token_rotation_checklist`.
- **Guardrails `D1`–`D8` y Hybrid Safe Mode:** Arranca en solo lectura (`DOCKERHUB_ALLOW_WRITES=false`). Protege automáticamente `latest`, tags inmutables, tags SemVer, digests de rollback `N-1` (`OPS-BACKUP-BEFORE-MUTATE-01`), bloqueo no anulable contra auto-revocación del token activo (`D7`), cerrojos opt-in para borrado de repos (`D5`) y mutaciones de tokens/orgs (`D6`), y planes firmados HMAC-SHA256 (`TTL <= 300s`, `timingSafeEqual`, anti-replay).
- **SecOps e Integración Ops-11X:** Motor determinista `HUB-SEC-001..016` (sin `PASS` hardcodeados), `hub_verify_ops11x_digest` (`OPS-IMG-SYNTHETIC-DIGEST` + `N-1`), instantáneas de *drift* `0600` (SHA-256/Ed25519) y exportación SARIF 2.1.0 `0600` + `.sha256`.
- **HTTP Streamable Endurecido y CLI de 12 Subcomandos:** Auth fail-closed Bearer/RBAC/JWT, allowlists Host/CIDR, 6 cabeceras OWASP OSHP, `/healthz`, `/metrics` Prometheus, auditoría NDJSON `0600` y CLI *agent-first* (`--json`, `--quiet-ok <= 512 B`, anti-bloqueo `QA-CLI-TTY-01`, salida `6` ante flags con secretos).
- **Bloqueo de Endpoints Retirados:** Bloquea localmente sin tráfico de red los endpoints retirados de diciembre de 2023 (`RETIRED_ENDPOINT_FORBIDDEN`).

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

# HTTP Streamable endurecido (requiere MCP_HTTP_TOKEN >= 32 chars, RBAC YAML 0600 o clave JWT 0600)
MCP_HTTP_TOKEN="<secreto-aleatorio-32+-chars>" npx -y @sinfallas/mcp-dockerhub-rest serve --transport http --host 127.0.0.1 --port 3000
```

## Especificaciones y Gobernanza

- **Especificaciones (`specs/`):** [Spec EARS Canónica (`REQ-001`..`REQ-026`, 26/26 PASS)](specs/mcp-dockerhub-rest-v1-core.spec.md) · [Catálogo API y 36 Herramientas](specs/02-dockerhub-api-coverage-and-tools.md) · [Arquitectura](specs/03-architecture-and-modules.md) · [Guardrails y SecOps](specs/04-security-guardrails-and-ops11x.md) · [Pirámide QA y Laboratorio](specs/05-qa-11x-test-pyramid-and-lab.md)
- **Gobernanza:** [AGENTS.md](AGENTS.md) · [ROADMAP.es.md](ROADMAP.es.md) · [CHANGELOG.es.md](CHANGELOG.es.md) · [TESTING.es.md](TESTING.es.md) · [SECURITY.es.md](SECURITY.es.md) · [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [Arquitectura FINOS CALM](architecture/mcp-dockerhub-rest.calm.json)
