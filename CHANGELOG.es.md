<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Registro de Cambios

Todos los cambios notables de `@sinfallas/mcp-dockerhub-rest` se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) y [Versionado Semántico](https://semver.org/).

## [Unreleased]

### Planificado
- Repositorio dedicado de laboratorio offline `mcp-dockerhub-lab` (`QA-LAB-11X-STD`) y publicación en el portal `docs-11x`.

## [1.0.0] - 2026-12-24

### Añadido
- **Ola 0 — Gobernanza QA-11X Enterprise y Especificaciones EARS Aprobadas:**
  - Configuración QA-11X Enterprise (`.qa-11x.json` v3 con `tier: "enterprise"`, `specsDir: "specs"`, `requireFeatureSpecs: true`, `roadmapPolicy: "living"`), `AGENTS.md`, `LICENSE` (MIT), `.github/CODEOWNERS`, `.agents/boundaries.json`, `docs/adr/0001-record-architecture-decisions.md`, modelo FINOS CALM 1.2 (`architecture/mcp-dockerhub-rest.calm.json`) y suite completa aprobada de especificaciones v1 (`specs/mcp-dockerhub-rest-v1-core.spec.md`, `REQ-001`..`REQ-026`, más 4 especificaciones técnicas).
- **Ola 1 (`v0.1.0`) — Fundaciones TypeScript Estrictas, Seguridad y Cliente Dual Hub/OCI (`REQ-001`..`REQ-011`, `REQ-024`):**
  - TypeScript estricto (`Node >= 20.19.0`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`), ESLint (`CC <= 5`, Cognitiva `<= 5`, `max-params <= 4`, `max-depth <= 3`), Prettier, Vitest `v8` (`perFile: true >= 95%`), Stryker (`MSI >= 80%`), entorno Docker QA Rule Zero no-root (`Makefile`, `docker-compose.qa.yml`, `scripts/qa.sh`, `scripts/verificar-secretos.sh`, `scripts/auditar-infra.sh`, `scripts/actualizar-grafos-graphify.sh`), `lefthook.yml` y CI de solo lectura (`.github/workflows/qa-11x-pr.yml`).
  - Configuración mono/multi-cuenta con credenciales separadas (`src/config/{env,profiles,inventory}.ts`), `fileGuard` POSIX `0600` y anti-symlink, validadores estrictos y regex anti-ReDoS, redactor recursivo fail-closed `SEC-06`/`SEC-10`, guardia HTTPS `:443` anti-SSRF con modo offline air-gap y registro de auditoría NDJSON `0600`.
  - Cliente dual nativo solo HTTPS (`HubClient` con `POST /v2/auth/token` single-flight, refresco proactivo, backoff `X-RateLimit-*` + `429 Retry-After`, *circuit breaker* por cuenta, paginación acotada y bloqueo local `RETIRED_ENDPOINT_FORBIDDEN` sobre rutas retiradas de dic-2023; `OciClient` para índices multi-arch, digests, config/labels, referrers y cuotas `RateLimit-*`) junto a `FakeDockerHubServer` local.
- **Ola 2 (`v0.2.0`) — Guardrails `D1`–`D8`, Hybrid Safe Mode, 36 Herramientas MCP y SecOps Ops-11X (`REQ-012`..`REQ-020`):**
  - Cadena de guardrails `D1`–`D8` (incluyendo bloqueo no anulable `D7` contra auto-revocación y retención de digest `N-1`) y planificador Hybrid Safe Mode firmado HMAC-SHA256 (`TTL <= 300s`, `timingSafeEqual`, anti-replay de un solo uso).
  - Poda gobernada de tags (`hub_prune_tags_plan` / `hub_execute_safe_plan`, `max_delete <= 100`, `keep_last`, filtros de edad/inactividad/regex y advertencia `D8` de digest compartido).
  - 36 herramientas MCP curadas en 4 perfiles (`sre-ro`: 19 solo lectura por defecto, `release-ops`: 28, `admin-ops`: 35, `full`: 36) con validación Zod, `outputSchema`, sobres duales `content` + `structuredContent` (`<= 16 KiB`), anotaciones MCP, 4 recursos `dockerhub://` y 4 prompts `sop_*` sanitizados (`SEC-17`), verificados sobre `InMemoryTransport` real del SDK MCP.
  - Auditor determinista `HUB-SEC-001..016` (sin `PASS` hardcodeados), verificador Ops-11X `hub_verify_ops11x_digest` (`OPS-IMG-SYNTHETIC-DIGEST` + `OPS-BACKUP-BEFORE-MUTATE-01`), instantáneas de *drift* `0600` (SHA-256/Ed25519) y exportador SARIF 2.1.0 `0600` + `.sha256`.
- **Ola 3 (`v1.0.0` GA) — HTTP Streamable Endurecido, CLI de 12 Subcomandos y Publicación Soberana (`REQ-021`..`REQ-026`):**
  - HTTP Streamable sin estado endurecido (`POST /mcp`, Static Bearer `>= 32` / RBAC YAML `0600` / JWT local `ES256`–`RS256`, allowlists Host/CIDR, 6 cabeceras OWASP OSHP, rechazo `415`/`413`/`429`, `/healthz` privado, `/metrics` Prometheus autenticado y log NDJSON `0600`).
  - CLI completa de 12 subcomandos (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `repo`, `tag`, `prune`, `audit`, `upgrade`, `completion`) con protección `QA-CLI-TTY-01`, rechazo de flags secretos (exit `6`), `--json`, `--quiet-ok <= 512 B` y comprobación SSRF-safe en `doctor --live` / `upgrade`.
  - `assets/SKILL.md` (`< 16 KB`), catálogo offline (`schemas/dockerhub-endpoints-v2.json`), manifiesto Official MCP Registry (`server.json`, validado con `mcp-publisher v1.8.16` pineado por SHA-256), prueba de paridad (`tests/unit/schemaDrift.test.ts`), publicador soberano Docker no-root (`scripts/publicar-mcp.sh`) y verificador de instalación limpia (`scripts/smoke-npmjs-install.sh`).
