<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Registro de Cambios

Todos los cambios notables de `@sinfallas/mcp-dockerhub-rest` se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) y [Versionado Semántico](https://semver.org/).

## [Unreleased]

## [1.3.0] - 2027-01-01

### Añadido
- **Comparación de SBOM y Attestations OCI v1.1 (`hub_diff_sbom_attestations` + CLI `tag sbom-diff`, `REQ-031`):** Se añadió la herramienta solo lectura #37 en `sre-ro` (`20/29/36/37` por perfil) y el subcomando CLI `tag sbom-diff <ns/repo> <base-ref> <target-ref> [--registry <host>]`:
  - Descubre attestations mediante la API OCI 1.1 Referrers (`GET /v2/{ns}/{repo}/referrers/{digest}`), descriptores `attestation-manifest` embebidos en el índice OCI y fallback automático OCI 1.1 Referrers Tag Schema (`GET /v2/{ns}/{repo}/manifests/sha256-<hex>` cuando Referrers responde `404`/`405`/`501`).
  - Descarga hasta `12` manifiestos de attestation y blobs JSON/DSSE acotados (`<= 2 MiB` en streaming y decodificación base64, cero capas de filesystem), analiza sobres DSSE base64, statements in-toto planos, CycloneDX (`components[]`), SPDX (`packages[]` + purls `externalRefs`) y firmantes Cosign/Sigstore/builder con redacción `SEC-06` fail-closed, devolviendo un diff determinista (`compareCodeUnits`) con paquetes añadidos/eliminados/actualizados, `predicateType`s, firmantes y advertencias acotadas.
- **Allowlist Multi-Registry OCI v1.1 Estrictamente Opt-In (`DOCKERHUB_OCI_EXTRA_REGISTRIES`, `REQ-032`):** Graduación del Hito 5 sin relajar los valores por defecto de Docker Hub v1 (`DOCKERHUB_OCI_EXTRA_REGISTRIES`, `DOCKERHUB_OCI_EXTRA_AUTH_REALMS` y `DOCKERHUB_OCI_EXTRA_BLOB_HOSTS` vacíos `[]` por defecto):
  - Añade el parámetro opcional `registry` en `hub_inspect_oci_manifest`, `hub_compare_tags`, `hub_diff_sbom_attestations` y `--registry <host>` en CLI para consultar GHCR, Zot, Harbor u otros registros OCI públicos RFC-1123 sobre HTTPS `:443` explícitamente permitidos (máximo `16` hosts, rechazando IPs literales/localhost/comodines/puertos).
  - Implementa intercambio estándar OCI Distribution v2 `WWW-Authenticate: Bearer` (`src/client/ociAuthChallenge.ts`) con validación fail-closed `SSRF_BLOCKED` del `realm` (permitiendo solo `{registryHost, auth.docker.io, ...DOCKERHUB_OCI_EXTRA_AUTH_REALMS}` sobre HTTPS `:443` con *DNS pinning* `undici.Agent`) y expone `oci_extra_registries` en `dockerhub://guardrails`.
- **Certificación Enterprise (`REQ-033`):** Añadidas `specs/v130-sbom-diff-and-oci-optin.spec.md` (`3/3` EARS PASS; `33/33` totales) y `tests/unit/v130SbomAndMultiRegistry.test.ts` (`22` archivos de prueba, `87/87` pruebas, **99.71% líneas / 97.62% ramas / 99.75% funciones**, `>= 95%` en cada archivo), Stryker ampliado a `29` módulos críticos (**84.44% MSI**: `ociAuthChallenge.ts` `85.48%`, `sbomDiffService.ts` `84.97%`), grafo AST Graphify actualizado (`1,548` nodos / `4,530` aristas) y paridad `1.3.0` en `package.json`, `server.json`, `schemas/dockerhub-endpoints-v2.json`, FINOS CALM (`7/6/7`), `assets/SKILL.md` y documentación EN/ES.

## [1.2.1] - 2026-12-31

### Corregido
- **Allowlist CDN CloudFront de Blobs OCI de Docker Hub (`src/security/ssrfGuard.ts`):** Se añadieron `production.cloudfront.docker.com` y el sufijo estricto `.cloudfront.docker.com` a la lista blanca SSRF `oci-blob` (en paridad con `.cloudflare.docker.com` y `.r2.cloudflarestorage.com`) para permitir redirecciones `307` firmadas desde `registry-1.docker.io` hacia el CDN AWS CloudFront de Docker Hub manteniendo la eliminación de `Authorization`/`Cookie` y el rechazo de dominios similares (`evil-cloudfront.docker.com`, `evil.cloudfront.net`).
- **Holgura de tmpfs `/tmp` para Trivy Vulnerability DB en CI (`scripts/auditar-infra.sh`):** Aumentado el límite `--tmpfs /tmp` del contenedor de auditoría de vulnerabilidades Trivy en línea de `size=128m` a `size=1g` para evitar fallos `no space left on device` al descargar el artefacto OCI `trivy-db:2` (`>=150 MiB`) en runners de GitHub Actions con caché fría, con aserción de regresión en `tests/integration/scriptsAndInfra.test.ts`.

### Añadido
- **Certificación de Mutación Stryker en 27 Módulos (`84.41%` MSI):** Añadido `tests/unit/mutationHardeningV12.test.ts` elevando la suite unitaria/protocolo/integración a `21` archivos / `80/80` pruebas (`99.63%` líneas / `97.55%` ramas / `99.72%` funciones) y certificando los `27` módulos críticos en **`84.41%` MSI** (`3,361` eliminados, `78` timeout, `0` errores en `4,074` mutantes; `postureRules.ts` `97.54%`, `safePlanExecutor.ts` `97.85%`, `webhookService.ts` `95.38%`, `outputEnvelope.ts` `86.58%`).
- **Hito 4 Graduado (`100%` Completado):** Publicado `@sinfallas/mcp-dockerhub-rest@1.2.0` en vivo en `npmjs.org` y el Registro Oficial MCP (`io.github.tecno-consultores/mcp-dockerhub-rest@1.2.0`), superado el smoke limpio `./scripts/smoke-npmjs-install.sh 1.2.0`, certificada la Ronda 2 de `mcp-dockerhub-lab` (`6/6` escenarios offline, `23/23` BATS, `4/4` pruebas unitarias Node) y entregadas las propuestas bilingües EN/ES de Escritor Único en `docs-11x/propuestas/` y `ops-11x-website/propuestas/`.

## [1.2.0] - 2026-12-29

### Seguridad
- **Orden de Guardrails en Safe Mode Portable (`executePortableSafePlan`):** Verificación no destructiva de firma HMAC, TTL y anti-replay ANTES de ejecutar `enforceActionGuardrails` sobre el plan verificado (cerrando bypass por suplantación de `action` en planes en memoria y aplicando `D1` sobre cada `target.id` en `delete_repository`).
- **Aplicación de Scope `dockerhub:read` en Streamable HTTP:** Rechazo con `403 Forbidden` en `POST /mcp` para principales con solo `dockerhub:metrics` o sin scopes.
- **Ciclo de Vida de Streams Anti-SSRF y Egress Offline en Webhooks:** Se mantiene `undici.Agent` activo hasta consumir/cancelar el cuerpo (evitando bloqueos de streaming y fugas en redirecciones/cuerpos sobredimensionados) y se verifica `OFFLINE_MODE_ACTIVE` antes de resolver DNS en `createWebhook`.
- **Endurecimiento contra Symlinks Colgantes y Pre-`mkdirSync`:** Validación de ancestros symlink antes de `mkdirSync` en `fileGuard.ts` y sustitución de `fs.existsSync` por `lstatSync` en `fileGuard.ts`, `pathConfinement.ts` y `safePlanJournal.ts` para fallar cerrado con `FILE_PERMISSION_ERROR`.
- **Redacción y Tope de Envelopes de Error:** Redacción de `account` y `hint` más límite `<= maxBytes` en `buildErrorToolResult`.
- **Scripts Rule Zero y Guardas de Publicación:** Ejecución obligatoria de Guarda `G2` (`qa.sh pack`) también en publicación real y allowlist estricta `NPM_TOKEN`/`MCP_GITHUB_TOKEN` en `scripts/publicar-mcp.sh`; eliminación del bypass `MCP_DOCKERHUB_SKIP_TRIVY`, validación recursiva/symlink en `scripts/verificar-secretos.sh`, y endurecimiento `read_only`/`init`/`flock`/límites/enmascaramiento `.env*` en `docker-compose.qa.yml` y `scripts/*.sh`.

### Corregido
- Alineación de hidratación y límites de paginación entre `diffNamespaceState` y `auditSecurityPosture` (`SNAPSHOT_REPO_LIMIT`/`SNAPSHOT_TAG_LIMIT`) eliminando falsos positivos de drift `HUB-SEC-016`, y normalización de tokens OAT (`id`/`label`/`resources`/`last_used_at`) en `tokenOrgService.ts`.
- **Endurecimiento de Convergencia Ronda 2 (Ola `MEDIUM`):**
  - Tope exacto UTF-8 (`Buffer.byteLength <= maxBytes`) seguro frente a pares sustitutos en `capErrorEnvelope` (`outputEnvelope.ts`), cancelación previa del cuerpo de redirección antes de errores `resolveNextRedirect` (`ssrfGuard.ts`), rechazo `SAFE_PLAN_INVALID` ante planes portables alterados en memoria y ordenamiento determinista UTF-16 independiente de locale (`compareCodeUnits`) en `safeMode.ts`, `snapshotHelper.ts` y `complianceService.ts`.
  - Propagación de `baseline_file` y `ed25519_public_key_file` en `exportComplianceSarif`, CLI `audit --sarif` / `export-compliance` y herramienta MCP `hub_export_compliance_sarif` para evaluar `HUB-SEC-016` dentro de exportaciones SARIF.
  - Detección de JWTs base64url terminados en `-` (`redactor.ts`, `fileGuard.ts`) y redacción de tokens `Bearer` opacos; validación estricta de `username` y `allow_writes` booleano en `inventory.ts`, validación de arreglo `scopes` en `http/auth.ts`, uso de `parseBoolFlag` para `DOCKERHUB_OFFLINE` en `cli/doctor.ts`, y normalización de rutas/porcentajes/mayúsculas en `assertNotRetiredEndpoint` (`endpoints.ts`).
  - Comparación con `targetDigest` normalizado en `verifyOps11xDigest`, auditoría combinada de PATs + OATs de organización, detección de tokens nunca usados `> 90d` (`HUB-SEC-012`) y webhooks con userinfo/`api_key`/`access_token` (`HUB-SEC-007`), y enrutamiento resiliente (`401`/`429`/circuit breaker + fail-soft) de `OciClient.maybeFetchConfig`.
  - Endurecimiento de `scripts/smoke-npmjs-install.sh` (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--read-only`/`--init`, validación de argumentos/tarball, aserciones HTTP `401`/JSON-RPC/`/metrics`), enmascaramiento `.env*` en `publish_mcp_registry` (`scripts/publicar-mcp.sh`), adición de `accounts.yml`/`rbac.yml`/`safe-plan-journal.json` en `.gitignore`, eliminación de egress a IP pública viva en `coverageEdges.test.ts`, validación estricta de dependencias runtime en `trimodalInvariants.test.ts` y sincronización de `specs/`, `TESTING.{md,es.md}`, `ROADMAP.{md,es.md}` y `AGENTS.md`.
- **Pulido de Convergencia Ronda 3 (`MEDIUM` + `LOW`):** Normalización de barras invertidas en `assertNotRetiredEndpoint` (`endpoints.ts`), eliminación de `(-Infinity)-(-Infinity)=NaN` en comparadores de tags sin fecha y últimos `localeCompare` (`guardrails.ts`, `pruneService.ts`, `tagService.ts`), validación de tipos para todos los escalares/objetos YAML restantes en `inventory.ts`, paridad `AbortSignal.any` en `executeDirectHop` (`ssrfGuard.ts`), inyección de `env` en `CliRuntimeDeps` con pruebas negativas de clave Ed25519 incorrecta en SARIF (`convergenceHardeningR2.test.ts`) y ajuste final de anclas en la Matriz de Conformidad.

### Añadido
- Suite determinista L14 Property-Based, Metamórfica, Stateful MBT y Fuzzing Acotado (`tests/unit/propertyAndFuzz.test.ts`), pruebas de endurecimiento de convergencia Rondas 1–3 (`tests/unit/convergenceHardeningR1.test.ts`, `tests/unit/convergenceHardeningR2.test.ts`), aserciones de contrato MCP `outputSchema`/annotations/redacción de webhooks y cobertura ampliada de mutación Stryker (`27` módulos críticos).

## [1.1.0] - 2026-12-27

### Añadido
- **DNS Pinning Anti-SSRF y Protección Completa IPv4/IPv6 (`REQ-028`):**
  - Nuevo módulo puro de clasificación IPv4/IPv6 128-bit `BigInt` y CIDR (`src/security/ipRange.ts`) bloqueando rangos privados, loopback, link-local, RFC 5737 TEST-NET, RFC 3849 doc prefix, NAT64 (`64:ff9b::/96`), IPv4-compatible e IPv4-mapped IPv6 normalizadas (`::ffff:7f00:1` / `::ffff:127.0.0.1`).
  - Integrado `undici.Agent` con `connect.lookup` validado (`createSsrfSafeAgent`) en `src/security/ssrfGuard.ts` contra *DNS rebinding* TOCTOU, eliminación de cabeceras `Authorization`/`Cookie` en redirecciones cross-origin (`307` OCI → CDN de blobs) y lectura streaming acotada con cancelación `ReadableStream`.
- **Confinamiento de Archivos en Streamable HTTP y Anti-Batch (`REQ-027`):**
  - Nuevo `src/security/pathConfinement.ts` exigiendo `DOCKERHUB_DATA_DIR` (fail-closed si no está definido sobre HTTP) y scope `dockerhub:mutate`/`dockerhub:admin` para escrituras locales (`hub_export_compliance_sarif`, `hub_diff_namespace_state` con `save_snapshot_path`).
  - Rechazo fail-closed `400 Bad Request` a arrays JSON-RPC batch en `POST /mcp`, estado persistente `sharedBundles` entre peticiones HTTP (para `/metrics`, single-flight JWT y *circuit breaker*), normalización de etiquetas Prometheus y captura segura `500` (`handleRequestSafe`).
- **Safe Mode CLI Cross-Process y Entrypoint Symlink-Safe (`REQ-029`):**
  - Nuevo diario persistente `chmod 0600` anti-replay (`src/security/safePlanJournal.ts`, `DOCKERHUB_PLAN_JOURNAL_FILE`) con evicción por TTL, verificación HMAC portable (`verifyAndConsumePortable`), 13.º subcomando CLI `plan execute <plan-file>` y módulo `src/cli/entry.ts` (`fs.realpathSync` + detección de pipe no-TTY en `serve`).
- **Suites de Pruebas de Mundo Real, Scripts y Trimodales L13 (`REQ-030`):**
  - Nuevas suites `tests/integration/cliSubprocessReal.test.ts` (binario vía symlink real, servidor HTTP + `SIGTERM`, pipe stdio no-TTY, Safe Mode entre procesos + anti-replay, `sha256sum -c` tras mover SARIF), `tests/integration/networkRealWorld.test.ts` (timeout TCP real, `307` cross-origin sin `Authorization`, stream `chunked` cortado, bloqueo *DNS rebinding* `undici.Agent`), `tests/integration/scriptsAndInfra.test.ts` y `tests/unit/trimodalInvariants.test.ts` (L13 Virgin/Nominal/Degraded + cero `devDependencies` en `dist/`).
  - Incluido `src/index.ts` en cobertura `perFile >= 95%` y ampliado Stryker Mutator a 21 módulos críticos.

### Corregido
- **Fidelidad Docker Hub API v2 y OCI Registry v2:**
  - Resolución del manifiesto hijo de plataforma (`linux/amd64` preferido) en índices OCI multi-arch para `HUB-SEC-009`; resiliencia `401`/`429`/`CircuitBreaker` en `OciClient`.
  - Conexión completa de OATs (`/v2/orgs/{org}/access-tokens[/{id}]`) mediante parámetro opcional `org`, paginación en webhooks/grupos/miembros/audit logs (`logs`), hidratación de `full_description`/`immutable_tags_settings` en `postureService.ts` y soporte de `p.variant` en `verifyOps11xDigest`.
  - Aislamiento por cuenta en `HUB-SEC-015`, sustitución del booleano falsificable `drift_detected` en `HUB-SEC-016` por verificación criptográfica real de `baseline_file` (SHA-256 + Ed25519 opcional) y archivos `.sha256` portables con `path.basename`.
  - Corrección del orden `D8` y tags nuevos con `tag_last_pulled: null` en `pruneService.ts`; prioridad de tags release en `computeNMinus1Digest`; eliminación del literal `'active-session-pat'` en `D7` (usando UUID configurado / JWT `jti` / `is_current_session`).
  - Endurecimiento de `validateSafeRegex` (bloqueo de *lookbehinds* y alternancias cuantificadas, permitiendo cuantificadores *lazy*), tope exacto UTF-8 `<= maxBytes` en `outputEnvelope.ts`, evicción de buckets en `DualRateLimiter`, JWT `nbf` + mismatch de clave, rechazo de secretos en RBAC YAML, `GUARDRAIL_BLOCKED` estricto en `hub_delete_tag_plan`, y validación fail-closed de flags/targets/exit `5` en CLI.
  - Enlazado `dockerhub://endpoints-catalog` directamente a `schemas/dockerhub-endpoints-v2.json` y eliminado el propósito SSRF huérfano `'docs'`.
- **Scripts, CI, Especificaciones y Documentación Bilingüe:**
  - Delegación de `Makefile` y `lefthook.yml` a `./scripts/qa.sh`, ajuste `NODE_OPTIONS=--max-old-space-size=3072` en contenedores 4g, carga segura `0600` sin `source` en `scripts/publicar-mcp.sh`, exigencia de `main` limpio para publicar, smoke symlink + Streamable HTTP en `scripts/smoke-npmjs-install.sh`, y sincronización de FINOS CALM 1.2 (`7` nodos, `6` relaciones, `7` controles), specs EARS (`REQ-001..REQ-030`) y documentación EN/ES.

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
