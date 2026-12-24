<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](README.md) · **Español**

**Servidor Model Context Protocol (MCP) independiente zero-trust y CLI *agent-first* para la API REST v2 de Docker Hub y el Registry OCI v2 — parte de la familia Ops-11X de Infraestructura Soberana y Herramientas.**

- **Repositorio:** [`tecno-consultores/mcp-dockerhub-rest`](https://github.com/tecno-consultores/mcp-dockerhub-rest) · **Licencia:** `MIT`
- **Registros de Publicación:** npmjs [`@sinfallas/mcp-dockerhub-rest`](https://www.npmjs.com/package/@sinfallas/mcp-dockerhub-rest) · Official MCP Registry [`io.github.tecno-consultores/mcp-dockerhub-rest`](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-dockerhub-rest) (distribución soberana `npmjs`-only vía `scripts/publicar-mcp.sh`)
- **Nivel de Gobernanza:** **QA-11X Enterprise** (`.qa-11x.json` v3 · FINOS CALM 1.2 · Desarrollo Guiado por Especificaciones EARS)
- **Estado:** `Ola 0` — Especificaciones y Gobernanza Enterprise completas (`specs/`, `Status: DRAFT` pendiente de aprobación antes de iniciar la implementación en Ola 1)

---

## Posicionamiento en Ops-11X

`@sinfallas/mcp-dockerhub-rest` cubre el pilar de **Gobernanza de Registros de Contenedores y Ciclo de Vida de Imágenes** dentro de Ops-11X junto a `mcp-proxmox-rest`, `mcp-mikrotik-rest` y `mcp-nginx-proxy-manager` — con **cero montaje de `/var/run/docker.sock`, cero SSH, modo solo lectura por defecto (`sre-ro`) y Hybrid Safe Mode con planes firmados HMAC**.

## Capacidades Diseñadas para v1 (`specs/`)

- **Cliente Dual Nativo:** Docker Hub API REST v2 (`https://hub.docker.com/v2/namespaces/...`, `POST /v2/auth/token`) + Registry OCI v2 de Docker Hub (`auth.docker.io` / `registry-1.docker.io`) para digests `@sha256:` exactos, inspección multi-arquitectura, etiquetas/config/attestations y telemetría de cuotas `RateLimit-*`.
- **Cobertura Práctica Completa v1 (`36` herramientas MCP curadas en `4` perfiles + CLI `--json`):** CRUD/metadatos/README/privacidad de repositorios, listado/inspección/borrado de tags, **poda gobernada (*Safe Prune*)** por políticas (`keep-last`, `older-than`, regex, `--dry-run`), *Immutable Tags*, Webhooks, Colaboradores/Grupos/Equipos, inventario y gestión de PATs/OATs, búsqueda pública, Audit Logs y auditorías SecOps/Ops-11X (`HUB-SEC-001..016` + SARIF 2.1.0 `0600` + verificación de digest `N-1`).
- **Guardrails `D1`–`D8` y Hybrid Safe Mode:** Solo lectura por defecto (`DOCKERHUB_ALLOW_WRITES=false`), protección automática de `latest`, tags inmutables, tags SemVer y digest `N-1` (`OPS-BACKUP-BEFORE-MUTATE-01`), protección no anulable contra auto-revocación del token activo (`D7`), cerrojos opt-in para borrado de repositorios y mutación de tokens/orgs, y planes firmados HMAC-SHA256 (`TTL <= 300s`).
- **Prevención de Endpoints Retirados:** Bloquea explícitamente los endpoints obsoletos de Image Management eliminados en diciembre de 2023 (`/delete-images`, `/images-summary`, `/repositories/{repo}/images`).

## Conjunto de Especificaciones (`specs/`)

1. [specs/mcp-dockerhub-rest-v1-core.spec.md](specs/mcp-dockerhub-rest-v1-core.spec.md) — Requisitos canónicos EARS (`SPEC-MCP-DOCKERHUB-V1-CORE`, `REQ-001`..`REQ-026`) y Matriz de Conformidad.
2. [specs/02-dockerhub-api-coverage-and-tools.md](specs/02-dockerhub-api-coverage-and-tools.md) — Mapa completo de Docker Hub API v2 + OCI Registry v2, rutas retiradas, 36 herramientas MCP, 4 perfiles, recursos, prompts y CLI.
3. [specs/03-architecture-and-modules.md](specs/03-architecture-and-modules.md) — Arquitectura modular TypeScript clean-room (`Node >= 20.19.0`), autenticación, presupuesto de *rate limits*, *circuit breaker*, paginación y sobres compactos.
4. [specs/04-security-guardrails-and-ops11x.md](specs/04-security-guardrails-and-ops11x.md) — Guardrails `D1`–`D8`, Hybrid Safe Mode HMAC, redacción `SEC-06`/`SEC-10`, reglas `HUB-SEC-001..016`, SARIF 2.1.0 y contratos Ops-11X.
5. [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md) — Estrategia QA Rule Zero Enterprise, doble simulado de Docker Hub + OCI, Stryker Mutation, HTTP Streamable y laboratorio Ground-Truth.

## Documentos de Gobernanza

- [AGENTS.md](AGENTS.md) · [ROADMAP.es.md](ROADMAP.es.md) · [CHANGELOG.es.md](CHANGELOG.es.md) · [TESTING.es.md](TESTING.es.md) · [SECURITY.es.md](SECURITY.es.md) · [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [Arquitectura FINOS CALM](architecture/mcp-dockerhub-rest.calm.json)
