<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Hoja de Ruta Viva — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](ROADMAP.md) · **Español**

## Hitos Activos y Planificados

| Hito | Ola | Prioridad | Estado | Progreso |
| :--- | :--- | :---: | :---: | :---: |
| **Hito 0** | Ola 0 (`v0.1.0-spec`) — Gobernanza Enterprise y Especificaciones EARS | P0 | ✅ Completado | 100% |
| **Hito 1** | Ola 1 (`v0.1.0`) — Fundaciones, Núcleo de Seguridad y Cliente Dual Hub/OCI | P1 | 🚧 En Progreso | 0% |
| **Hito 2** | Ola 2 (`v0.2.0`) — Guardrails `D1`–`D8`, Hybrid Safe Mode, 36 Tools y SecOps | P1 | ⏳ Pendiente | 0% |
| **Hito 3** | Ola 3 (`v1.0.0` GA) — HTTP Streamable, CLI, Laboratorio y Publicación | P2 | ⏳ Pendiente | 0% |

## Hito 0: Ola 0 (`v0.1.0-spec`) — Gobernanza Enterprise y Especificaciones EARS *(Completado)*
- [x] Bootstrap del repositorio (`tecno-consultores/mcp-dockerhub-rest`, MIT), gobernanza QA-11X Enterprise (`.qa-11x.json` v3, `AGENTS.md`, FINOS CALM 1.2, ADR-0001, `CODEOWNERS`, fronteras de módulos).
- [x] Suite completa de especificaciones Docker Hub API v2 + OCI Registry v2 en `specs/` (`SPEC-MCP-DOCKERHUB-V1-CORE`, `REQ-001`..`REQ-026`, `Status: APPROVED`).
- [x] Ratificación del diseño por el operador (`Status: DRAFT -> APPROVED`) y anclaje en `session_flight_recorder` (`2026-12-24`).

## Hito 1: Ola 1 (`v0.1.0`) — Fundaciones, Núcleo de Seguridad y Cliente Dual Hub/OCI *(Planificada)*
- [ ] Andamiaje TypeScript estricto (`Node >= 20.19.0`) y entorno Docker QA Rule Zero no-root (`Makefile`, `docker-compose.qa.yml`, ESLint, Vitest, Stryker, Trivy).
- [ ] Configuración mono/multi-cuenta con credenciales separadas (`0600` YAML/JSON `*_env`), `fileGuard`, validadores estrictos, redactor fail-closed `SEC-06`/`SEC-10`, guardia SSRF/allowlist y *circuit breaker* por cuenta.
- [ ] Cliente adaptativo Docker Hub REST API v2 (`POST /v2/auth/token`, renovación single-flight JWT, manejo de `X-RateLimit-*` + `429 Retry-After`, paginación automática) + cliente OCI Registry v2 (`auth.docker.io` / `registry-1.docker.io` para manifiestos, digests, índices multi-arch y cuotas `RateLimit-*`) + doble de pruebas `FakeDockerHubServer` (cobertura `>= 95%` por archivo).

## Hito 2: Ola 2 (`v0.2.0`) — Guardrails `D1`–`D8`, Hybrid Safe Mode, 36 Herramientas MCP y SecOps Ops-11X *(Planificada)*
- [ ] Guardrails `D1`–`D8` (`latest`, SemVer, tags inmutables, retención de digest `N-1`, cerrojo no anulable `D7` contra auto-revocación, cerrojos opt-in para borrado de repos y mutación de tokens/orgs) + planificador Hybrid Safe Mode firmado con HMAC-SHA256 (`TTL <= 300s`).
- [ ] 36 herramientas MCP curadas en 4 perfiles (`sre-ro` por defecto, `release-ops`, `admin-ops`, `full`) con sobres duales `content` + `structuredContent`, anotaciones MCP, recursos `dockerhub://` y prompts `sop_*` verificados sobre `InMemoryTransport` real del SDK MCP.
- [ ] Poda gobernada `hub_prune_tags_plan` / `hub_execute_safe_plan`, auditor de postura `HUB-SEC-001..016`, verificador `hub_verify_ops11x_digest` (`N-1` + `@sha256:` no sintético), instantáneas canónicas de *drift* (SHA-256/Ed25519) y exportador SARIF 2.1.0 `0600`.

## Hito 3: Ola 3 (`v1.0.0` GA) — HTTP Streamable Endurecido, CLI Agent-First, Verificación Live y Publicación *(Planificada)*
- [ ] HTTP Streamable sin estado endurecido (`POST /mcp`, Static Bearer / RBAC YAML `0600` / JWT local `ES256`–`RS256`, cabeceras OWASP OSHP, allowlists Host/CIDR, `/healthz`, métricas Prometheus `/metrics`, log de auditoría NDJSON `0600`).
- [ ] CLI completa *agent-first* (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `repo`, `tag`, `prune`, `audit`, `upgrade`, `completion`) con protección `QA-CLI-TTY-01` y `--json` / `--quiet-ok`.
- [ ] Stryker `MSI >= 80%`, Trivy `0` HIGH/CRITICAL, paridad de manifiestos `package.json` (`mcpName`) + `server.json` (`io.github.tecno-consultores/mcp-dockerhub-rest`, `description <= 100` chars, `schemaDrift.test.ts`), publicador local Docker no-root `scripts/publicar-mcp.sh` (`--dry-run` / `--registry`) + `scripts/smoke-npmjs-install.sh`, laboratorio dedicado `mcp-dockerhub-lab` y propuesta de entrega en `docs-11x/propuestas/`.
