<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: `@sinfallas/mcp-dockerhub-rest` v1 — Servidor MCP Zero-Trust y CLI Agent-First para Docker Hub API v2 y OCI Registry v2

- **Spec-ID:** `SPEC-MCP-DOCKERHUB-V1-CORE`
- **Status:** `APPROVED`
- **Origin:** `FORWARD`
- **Scope:** `src/`, `schemas/`, `architecture/`, `package.json`, `server.json`, `scripts/`, `tests/`
- **Updated:** `2026-12-29`
- **Repository:** `tecno-consultores/mcp-dockerhub-rest` (`MIT`, público)
- **Package:** `@sinfallas/mcp-dockerhub-rest` (`v1.1.0`, `Node.js >= 20.19.0`, TypeScript estricto, distribución `npmjs` + Official MCP Registry)
- **Ecosystem Alignment:** Familia `Ops-11X` (hermano *standalone* zero-trust de `@sinfallas/mcp-proxmox-rest`, `@sinfallas/mcp-mikrotik-rest` y `@sinfallas/mcp-nginx-proxy-manager`; `0` acoplamiento de código con `ops-11x` o `qa-11x`)

> [!NOTE]
> **Especificación Aprobada (`Status: APPROVED`):** Requisitos EARS `REQ-001`..`REQ-026` (v1.0.0 GA) ampliados con `REQ-027`..`REQ-030` (remediación integral `v1.1.0` aprobada por el operador el `2026-12-27` y anclada en `session_flight_recorder`).

---

## 1. Requirements (EARS)

### 1.1 Fundaciones, Configuración Multi-Cuenta y Frontera de Archivos (`Wave 1`)

- **REQ-001** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE implementarse en TypeScript estricto sobre Node.js `>= 20.19.0` (`noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`), comunicándose exclusivamente vía HTTPS (`:443`) contra endpoints oficiales de Docker Hub (`hub.docker.com`, `auth.docker.io`, `registry-1.docker.io`) sin montar `/var/run/docker.sock`, sin invocar subprocesos `docker`/`ssh` y sin leer implícitamente `~/.docker/config.json`.
- **REQ-002** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE cargar la configuración desde variables de entorno mono-cuenta (`DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`, opcional `DOCKERHUB_DEFAULT_NAMESPACE`, `DOCKERHUB_ACCOUNT_TYPE`) o desde un inventario multi-cuenta YAML/JSON (`DOCKERHUB_INVENTORY_FILE`) que referencie secretos exclusivamente por nombres de variable de entorno (`*_env`), soportando perfiles de cuenta anónimos (solo lectura pública), PAT personales y OAT de organización.
- **REQ-003** `[MUST]` (`Unwanted`): SI un archivo local de inventario, política RBAC o clave criptográfica tiene permisos POSIX más amplios que `0600`, atraviesa un enlace simbólico fuera de su ruta canónica, o contiene campos de secreto en texto plano (`token`, `pat`, `oat`, `password`, `secret`), ENTONCES EL SISTEMA DEBE abortar fail-closed con código de salida `6` sin leer ni transmitir credenciales.
- **REQ-004** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE validar estrictamente todos los identificadores antes de emitir peticiones HTTP: `namespace` (`^[a-z0-9][a-z0-9._-]{1,254}$`), `repository` (`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`), `tag` (`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`), `digest` (`^sha256:[a-f0-9]{64}$`), UUIDs de tokens, expresiones regulares acotadas (longitud `<= 256`, rechazo de cuantificadores anidados vulnerables a ReDoS) y URLs de webhooks (`https://` obligatorio). SI cualquier entrada incumple validación, ENTONCES EL SISTEMA DEBE rechazarla con error estructurado `VALIDATION_ERROR` (exit code `2` en CLI) sin emitir tráfico de red.

### 1.2 Seguridad de Transporte, Redacción Fail-Closed y Resiliencia (`Wave 1`)

- **REQ-005** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE depurar todas las respuestas MCP, salidas CLI, errores, trazas y archivos SARIF mediante un redactor recursivo no mutante fail-closed (`SEC-06` / `SEC-10`) que elimine claves exactas (`secret`, `token`, `access_token`, `refresh_token`, `password`, `authorization`, `webhook_secret`, `pat`, `oat`, `jwt`, `private_key`, `passphrase`) y patrones regex (`dckr_pat_[A-Za-z0-9_-]+`, `dckr_oat_[A-Za-z0-9_-]+`, `Bearer\s+[^\s]+`, JWTs de 3 segmentos y credenciales incrustadas en query/userinfo de URLs de webhooks), lanzando `TypeError` ante objetos no nativos JSON.
- **REQ-006** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE restringir todas las conexiones salientes a una allowlist estricta HTTPS `:443` (`hub.docker.com`, `auth.docker.io`, `registry-1.docker.io`, CDNs firmadas de blobs OCI y `registry.npmjs.org` para `doctor --live`/`upgrade`), con `redirect: 'manual'`, resolución DNS anti-SSRF con *DNS pinning* sobre `undici.Agent` que bloquee IPs privadas/loopback/link-local/TEST-NET/NAT64/IPv4-mapped IPv6 (`10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `::1`, `::ffff:0:0/96` privado, `64:ff9b::/96`, `fc00::/7`, `fe80::/10`, `2001:db8::/32`), timeout `<= 15000ms` y tope streaming de cuerpo `<= 4 MiB` (`<= 64 KiB` para npm). SI `DOCKERHUB_OFFLINE=true`, ENTONCES EL SISTEMA DEBE fallar cerrado con `OFFLINE_MODE_ACTIVE` en todas las llamadas externas con `0` egress.
- **REQ-007** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE gestionar la autenticación de Docker Hub API v2 mediante `POST https://hub.docker.com/v2/auth/token` con coalescencia *single-flight*, refresco proactivo `60000ms` antes del vencimiento y exactamente `1` reintento tras `401 Unauthorized`, y gestionar tokens de alcance mínimo (*least-privilege scope*) en `https://auth.docker.io/token` para `registry-1.docker.io` separados en caché por `(account, repository, scope)`.
- **REQ-008** `[MUST]` (`State-driven`): MIENTRAS Docker Hub API o Registry responda con `X-RateLimit-*` / `RateLimit-*` o `429 Too Many Requests`, EL SISTEMA DEBE rastrear el presupuesto de tasa por cuenta, aplicar backoff acotado respetando `Retry-After` (máximo `2` reintentos, espera `<= 10000ms` en operaciones interactivas), y transicionar el *circuit breaker* por cuenta (`CLOSED -> OPEN -> HALF_OPEN`) tras `>= 3` fallos consecutivos de transporte/5xx para fallar rápido sin bloquear el agente.
- **REQ-009** `[MUST]` (`Unwanted`): SI algún módulo intenta invocar cualquiera de los endpoints retirados de Docker Hub Image Management (eliminados en diciembre de 2023: `/v2/namespaces/*/delete-images`, `/v2/namespaces/*/repositories/*/images`, `/images-summary`, `/images/*/tags`), ENTONCES EL SISTEMA DEBE bloquear la solicitud localmente con error `RETIRED_ENDPOINT_FORBIDDEN` antes de emitir tráfico de red.

### 1.3 Cliente Dual API v2 + OCI Registry v2 y Cobertura Funcional (`Wave 1–2`)

- **REQ-010** `[MUST]` (`Event-driven`): CUANDO se consulten listados paginados de Docker Hub (repositorios, tags, webhooks, tokens, grupos, miembros, audit logs o búsqueda pública), EL SISTEMA DEBE soportar paginación automática acotada (`limit` por defecto `50`, máximo `500` ítems por invocación), ordenamiento determinista y proyección compacta para mantener respuestas `<= 16 KiB` (o truncadas explícitamente con `truncated: true`, `next_page` y `total_count`).
- **REQ-011** `[MUST]` (`Event-driven`): CUANDO se invoque `hub_inspect_oci_manifest` o `hub_compare_tags` sobre `namespace/repo:tag` o `@sha256:...`, EL SISTEMA DEBE consultar `registry-1.docker.io/v2/{ns}/{repo}/manifests/{ref}` enviando cabeceras `Accept` compatibles con OCI Image Index v1, OCI Image Manifest v1, Docker Manifest List v2 y Docker Manifest Schema 2, devolviendo el `Docker-Content-Digest` canónico, la tabla de plataformas (`os/arch/variant` + digest + tamaño), metadatos de config/etiquetas `org.opencontainers.image.*` y presencia de manifiestos de *attestation*/referrers sin descargar capas de filesystem.
- **REQ-012** `[MUST]` (`Event-driven`): CUANDO se ejecuten operaciones de gestión de repositorios (`hub_list_repositories`, `hub_get_repository`, `hub_create_repository`, `hub_update_repository`, `hub_set_repository_privacy`, `hub_delete_repository_plan`), EL SISTEMA DEBE utilizar rutas canónicas `/v2/namespaces/{namespace}/repositories...`, crear nuevos repositorios como **privados por defecto** (`is_private: true` salvo especificación explícita), exigir Safe Mode al cambiar visibilidad de `private -> public` (`D4`), y exigir tanto el cerrojo opt-in `DOCKERHUB_ALLOW_REPO_DELETE=true` como Safe Mode HMAC para eliminar repositorios completos (`D5`).
- **REQ-013** `[MUST]` (`Event-driven`): CUANDO se gestionen tags e inmutabilidad (`hub_list_tags`, `hub_get_tag`, `hub_delete_tag_plan`, `hub_prune_tags_plan`, `hub_get_immutable_tags`, `hub_update_immutable_tags`, `hub_verify_immutable_tags`), EL SISTEMA DEBE exponer los endpoints oficiales `/v2/namespaces/{ns}/repositories/{repo}/tags...` y `/immutabletags[/verify]`, verificar previamente reglas de inmutabilidad antes de planificar borrados, y reportar siempre `results[].status` individual por tag en ejecuciones en lote sin devolver éxito global falso ante fallos parciales.
- **REQ-014** `[MUST]` (`Event-driven`): CUANDO se gestionen webhooks (`hub_list_webhooks`, `hub_create_webhook`, `hub_delete_webhook_plan`, `hub_get_webhook_history`), tokens PAT/OAT (`hub_list_access_tokens`, `hub_create_access_token`, `hub_revoke_access_token_plan`), grupos/equipos de organización (`hub_list_org_groups`, `hub_list_org_members`, `hub_manage_repo_group_access`) y audit logs (`hub_list_audit_logs`), EL SISTEMA DEBE operar exclusivamente sobre endpoints REST oficiales, redactar credenciales en URLs de webhooks, y devolver error estructurado `PLAN_FEATURE_UNAVAILABLE` (sin fallo no controlado) cuando una cuenta Personal carezca de derechos Team/Business para endpoints de organización o auditoría.

### 1.4 Guardrails `D1`–`D8`, Hybrid Safe Mode y Poda Gobernada (`Wave 2`)

- **REQ-015** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE arrancar estrictamente en modo solo lectura (perfil `sre-ro`, `DOCKERHUB_ALLOW_WRITES=false`). Cualquier mutación DEBE exigir simultáneamente: (a) perfil que incluya la herramienta, (b) `DOCKERHUB_ALLOW_WRITES=true`, (c) `allow_writes: true` en la cuenta objetivo (obligatorio por cuenta en inventario multi-cuenta; en modo mono-cuenta por entorno hereda `DOCKERHUB_ACCOUNT_ALLOW_WRITES ?? DOCKERHUB_ALLOW_WRITES`) y (d) scope RBAC `dockerhub:mutate` (o `dockerhub:admin`) cuando se sirva sobre Streamable HTTP.
- **REQ-016** `[MUST]` (`Unwanted`): EL SISTEMA DEBE aplicar en todas las operaciones destructivas la cadena de guardrails `D1`–`D8`:
  - `D1` (Namespaces/repos protegidos `DOCKERHUB_PROTECTED_REPOS` con comodines) bloquea borrados no autorizados;
  - `D2` protege `latest`, tags SemVer (`v?\d+\.\d+\.\d+`) y el digest `N-1` más reciente previo a `N` salvo override explícito en el plan;
  - `D3` verifica reglas de *immutable tags* antes de proponer borrado y excluye candidatos inmutables con razón explícita;
  - `D4` requiere plan Safe Mode al exponer un repositorio `private -> public`;
  - `D5` bloquea borrado de repositorios completos salvo `DOCKERHUB_ALLOW_REPO_DELETE=true`;
  - `D6` bloquea creación/revocación de PATs/OATs y mutaciones de org/grupos salvo `DOCKERHUB_ALLOW_TOKEN_MUTATIONS=true` / `DOCKERHUB_ALLOW_ORG_MUTATIONS=true`;
  - `D7` (no anulable) prohíbe revocar o eliminar el token PAT/OAT que está ejecutando la sesión activa;
  - `D8` verifica impacto de digests compartidos (advirtiendo si otro tag protegido comparte el mismo `sha256`).
  SI cualquier guardrail `D1`–`D8` se dispara sin condición permitida, ENTONCES EL SISTEMA DEBE abortar fail-closed con código `GUARDRAIL_BLOCKED` (exit code `6` en CLI) sin mutar Docker Hub.
- **REQ-017** `[MUST]` (`Event-driven`): CUANDO se planifique una operación destructiva (`hub_delete_tag_plan`, `hub_prune_tags_plan`, `hub_delete_repository_plan`, `hub_delete_webhook_plan`, `hub_revoke_access_token_plan`, `hub_set_repository_privacy` a público), EL SISTEMA DEBE generar un plan inmutable firmado con **HMAC-SHA256** (`TTL <= 300s`, secreto efímero `>= 32` bytes en memoria o provisto por entorno) con `plan_id`, `account`, `action`, `targets[]`, `skipped_protected[]`, `estimated_reclaim_bytes`, `expires_at` y `signature`. CUANDO se invoque `hub_execute_safe_plan`, EL SISTEMA DEBE validar firma en tiempo constante (`crypto.timingSafeEqual`), vigencia TTL, uso único (*anti-replay* en memoria) y coincidencia de cuenta; SI la firma es inválida, expiró o ya fue consumida, ENTONCES EL SISTEMA DEBE rechazar la ejecución con `SAFE_PLAN_INVALID` sin emitir mutaciones.
- **REQ-018** `[MUST]` (`Event-driven`): CUANDO se invoque `hub_prune_tags_plan`, EL SISTEMA DEBE evaluar políticas combinables (`keep_last >= 2` por defecto, `older_than_days`, `stale_pull_days`, `include_regex`, `exclude_regex`, `protect_latest: true`, `protect_semver: true`, `protect_n_minus_1: true`) con tope de seguridad `max_delete <= 100` por plan (evitando borrados catastróficos accidentales) y producir un resumen determinista verificable antes de cualquier eliminación.

### 1.5 Protocolo MCP, SecOps Ops-11X, Transporte HTTP y CLI Agent-First (`Wave 2–3`)

- **REQ-019** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE exponer exactamente `36` herramientas MCP curadas organizadas en `4` perfiles (`sre-ro` por defecto con `19` herramientas, `release-ops` con `28`, `admin-ops` con `35`, `full` con `36`), todas con validación Zod, `outputSchema`, sobres duales (`content` + `structuredContent`), anotaciones MCP (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), `4` recursos `dockerhub://` y `4` prompts `sop_*`, verificados sobre `InMemoryTransport` real del SDK MCP (`QA-CONTRACT-SDK-01`).
- **REQ-020** `[MUST]` (`Event-driven`): CUANDO se invoque `hub_audit_security_posture`, `hub_verify_ops11x_digest`, `hub_diff_namespace_state` o `hub_export_compliance_sarif`, EL SISTEMA DEBE:
  1. Evaluar las `16` reglas deterministas `HUB-SEC-001..016` sin hardcodear resultados `PASS` (reglas sin evidencia devuelven `SKIPPED`);
  2. Validar en `hub_verify_ops11x_digest` que un digest `@sha256:` objetivo existe en `registry-1.docker.io` (previniendo `OPS-IMG-SYNTHETIC-DIGEST`) y que existe al menos un digest distinto `N-1` retenido en el repositorio (`OPS-BACKUP-BEFORE-MUTATE-01`);
  3. Escribir instantáneas de *drift* y reportes **SARIF 2.1.0** redactados (`SEC-06`) de forma atómica con permisos `0600` y archivo `.sha256` acompañante, listos para ingestión en `qa-11x-hub` y `ops-11x`.
- **REQ-021** `[MUST]` (`Optional`): DONDE se inicie el servidor en modo Stateless Streamable HTTP (`serve --transport http`), EL SISTEMA DEBE exigir autenticación fail-closed (Static Bearer `>= 32` chars, archivo RBAC YAML `0600` o JWT local `ES256`/`RS256`), validar allowlists de `Host`/CIDR, aplicar las `6` cabeceras OWASP OSHP, rechazar cuerpos no JSON (`415`) o `> 256 KiB` (`413`), aplicar *rate limits* separados lectura/mutación (`429`), exponer `/healthz` privado y `/metrics` Prometheus autenticado, y registrar cada llamada en un log de auditoría NDJSON `0600` resistente a symlinks.
- **REQ-022** `[MUST]` (`Event-driven`): CUANDO se invoque el binario CLI `mcp-dockerhub-rest` sin subcomandos sobre un TTY interactivo (`process.stdin.isTTY && !args.includes('--stdio')`), EL SISTEMA DEBE imprimir ayuda de uso concisa y salir con código `0` en `<= 5000ms` (`QA-CLI-TTY-01`). EL SISTEMA DEBE exponer subcomandos CLI *agent-first* (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `repo`, `tag`, `prune`, `plan`, `audit`, `upgrade`, `completion`) con salida compacta `--json` (y `--quiet-ok <= 512 bytes` en mutaciones exitosas) y rechazar banderas con secretos en texto plano (`--token`, `--pat`, `--oat`, `--password`, `--secret`) con código de salida `6`.
- **REQ-023** `[SHOULD]` (`Optional`): DONDE se ejecute `doctor --live` o `upgrade`, EL SISTEMA DEBE soportar comprobación de actualizaciones SSRF-safe contra `registry.npmjs.org` (`HTTPS :443`, cuerpo `<= 64 KiB`, DNS público, omisión limpia en `--offline` / `DOCKERHUB_OFFLINE=true`) y sincronización opcional de `SKILL.md` sin mutar credenciales.
- **REQ-024** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE ejecutar todas las puertas de calidad Enterprise QA-11X exclusivamente dentro de Docker no-root efímero serializado (`--rm --restart=no --cap-drop=ALL --network none` para suites offline), garantizando `0` advertencias ESLint, complejidad ciclomática `CC <= 5`, cognitiva `<= 5`, `max-params <= 4`, `max-depth <= 3`, cobertura `>= 95%` por archivo (`perFile: true`), mutación Stryker `MSI >= 80%`, `0` hallazgos HIGH/CRITICAL en Trivy/`pnpm audit`, y modelo FINOS CALM válido.

### 1.6 Empaquetado `npmjs`, Official MCP Registry y Publicación Soberana (`Wave 3`)

- **REQ-025** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE mantener paridad exacta de versión SemVer y metadatos de registro entre `package.json` (`"name": "@sinfallas/mcp-dockerhub-rest"`, `"mcpName": "io.github.tecno-consultores/mcp-dockerhub-rest"`, `"publishConfig": { "access": "public" }`, `"bin": { "mcp-dockerhub-rest": "dist/cli.js" }`), `server.json` (`$schema` `2025-12-11/server.schema.json`, `name: "io.github.tecno-consultores/mcp-dockerhub-rest"`, `description <= 100` caracteres, `packages[0]` `registryType: "npm"`, `transport.type: "stdio"`, `packageArguments: ["serve", "--stdio"]` y variables de entorno declaradas con `isSecret: true` en `DOCKERHUB_TOKEN`), `architecture/mcp-dockerhub-rest.calm.json` y `dist/cli.js --version`, verificada automáticamente por `tests/unit/schemaDrift.test.ts`; la lista `"files"` de `package.json` DEBE excluir estrictamente `specs/`, `tests/`, `.env*` y artefactos internos.
- **REQ-026** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE proporcionar un publicador soberano local en Docker no-root (`scripts/publicar-mcp.sh` con banderas `--dry-run`, `--registry` y `--registry-only`, carga segura de `.env` `0600` sin `source`, verificación de rama `main` limpia, imagen base pineada `@sha256:` y binario `mcp-publisher` verificado por SHA-256 para `amd64`/`arm64`) y un verificador limpio de instalación (`scripts/smoke-npmjs-install.sh`), cumpliendo las guardas pre-release `G1` (`## [Unreleased]` activo en `CHANGELOG.{md,es.md}`), `G2` (`pnpm pack` + inspección de tarball y symlink) y `G4` (escaneo total de secretos sobre `git ls-files`), manteniendo los workflows de GitHub Actions estrictamente en solo lectura (`permissions: contents: read`, cero publicación automática desde la nube).

### 1.7 Endurecimiento de Mundo Real y Portabilidad Cross-Process (`v1.1.0`)

- **REQ-027** `[MUST]` (`Unwanted`): DONDE se opere en modo Streamable HTTP (`serve --transport http`), EL SISTEMA DEBE confinar estrictamente toda lectura/escritura local de archivos (`hub_export_compliance_sarif`, `hub_diff_namespace_state`, claves Ed25519 y baselines) dentro del directorio explícito `DOCKERHUB_DATA_DIR`, bloqueando fail-closed (`GUARDRAIL_BLOCKED`) cualquier operación de archivo si `DOCKERHUB_DATA_DIR` no está definido o si la ruta escapa mediante `..` o symlinks, y exigiendo scope RBAC `dockerhub:mutate` (o `dockerhub:admin`) para escrituras locales. ADEMÁS, `POST /mcp` DEBE rechazar arrays JSON-RPC batch (`400 Bad Request`) y compartir el estado de sesiones por cuenta (JWT single-flight, cuotas `/metrics` y *circuit breaker*) entre solicitudes del servidor HTTP.
- **REQ-028** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE eliminar la ventana TOCTOU de *DNS rebinding* mediante `undici.Agent` con `connect.lookup` validado por rangos privados/reservados IPv4/IPv6, eliminar cabeceras `Authorization` y `Cookie` en redirecciones cross-origin (`307` OCI → CDN de blobs), acotar lecturas `Transfer-Encoding: chunked` vía `ReadableStream.getReader()` con cancelación inmediata al superar `maxBodyBytes`, y resolver el manifiesto hijo de plataforma en índices OCI multi-arquitectura para evaluar `HUB-SEC-009` sobre imágenes reales.
- **REQ-029** `[MUST]` (`Event-driven`): CUANDO se generen y ejecuten planes Safe Mode en procesos CLI independientes (`prune --execute <file>` o `plan execute <file>`), EL SISTEMA DEBE verificar la firma HMAC-SHA256 portable con `DOCKERHUB_PLAN_SIGNING_SECRET`, registrar el consumo anti-replay en un diario persistente `chmod 0600` (`DOCKERHUB_PLAN_JOURNAL_FILE`) con evicción de entradas expiradas, y garantizar ejecución real del binario `dist/cli.js` invocado a través de symlinks (`fs.realpathSync`) y tuberías no-TTY (`serve` sin `--stdio`).
- **REQ-030** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE verificar cada elemento funcional crítico mediante pruebas de mundo real sin aserciones tautológicas (`tests/integration/cliSubprocessReal.test.ts`, `tests/integration/networkRealWorld.test.ts`, `tests/integration/scriptsAndInfra.test.ts`, `tests/unit/trimodalInvariants.test.ts`), manteniendo cobertura `perFile: true >= 95%` incluyendo el barrel `src/index.ts` y mutación Stryker `MSI >= 80%`.

---

## 2. Out of Scope (Anti-YAGNI — Excluido de v1)

Para entregar la mayor utilidad práctica en v1 sin complejidad innecesaria ni sobre-ingeniería, quedan explícitamente **fuera de alcance en v1**:

1. **Endpoints retirados de Docker Hub Image Management** (`/delete-images`, `/images-summary`, `/repositories/{repo}/images`, eliminados en diciembre de 2023).
2. **Subida de imágenes o transferencia de capas (`docker push` / blob uploads):** la construcción y publicación de blobs OCI pertenece a `docker buildx`, `regctl` o pipelines CI, no a un servidor MCP de gobernanza.
3. **Registros OCI externos a Docker Hub (Zot, GHCR, GitLab, ECR, Harbor):** v1 se enfoca 100% en Docker Hub API v2 + `registry-1.docker.io`; soporte multi-registry queda diferido a v2 tras consolidar el contrato.
4. **Provisionamiento SCIM 2.0, facturación/suscripciones de Docker Business y Docker Scout GraphQL:** fuera de v1 por depender de licencias corporativas específicas y esquemas volátiles.
5. **Automated Builds heredados de Docker Hub** y acceso directo a `~/.docker/config.json` o `/var/run/docker.sock`.
6. **Descarga o ejecución de contenedores locales** desde el servidor MCP (`OPS-RULE-ZERO`).
7. **Publicación automática en CI/CD en la nube e imagen runtime en Docker Hub para el propio servidor MCP:** siguiendo la política `npmjs`-only de los Fleet MCPs de Ops-11X (`mcp-proxmox-rest`, `mcp-mikrotik-rest`, `mcp-nginx-proxy-manager`), la distribución es exclusivamente `npmjs` + Official MCP Registry + GitHub Releases ejecutada localmente vía `scripts/publicar-mcp.sh`.

---

## 3. Contracts & Behavioral Invariants

- **Códigos de salida CLI:** `0` éxito, `1` error de ejecución/API, `2` argumento/configuración/validación inválida, `4` fallo de autenticación/red/TLS/rate-limit/circuit-breaker, `5` fallo parcial en lote o chequeo degradado, `6` bloqueo de seguridad/permisos/guardrail `D1`–`D8`/Safe Mode.
- **Contrato de Sobre MCP (`outputEnvelope`):** Toda herramienta devuelve `content` (resumen compacto JSON redactado) + `structuredContent` validado por `outputSchema`, incluyendo `ok`, `account`, `data` (o `error: { code, message, retryable, hint }`), `rate_limit` (cuando aplique) y `meta: { duration_ms, truncated }`.
- **Contratos Inter-Proyecto Ops-11X:**
  - `OPS-BACKUP-BEFORE-MUTATE-01` (`hub_verify_ops11x_digest` + guardrail `D2`).
  - `OPS-IMG-SYNTHETIC-DIGEST` (`hub_verify_ops11x_digest`).
  - `SEC-06` / `SEC-10` (redacción fail-closed en salidas y SARIF 2.1.0 `0600` compatible con `qa-11x-hub`).
- **Límites de Complejidad:** `CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, cobertura `perFile: true >= 95%`, Stryker `MSI >= 80%`.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `src/version.ts:L13` | `tests/unit/configInventory.test.ts:L36` | Wave 1 — TS strict (`Node >= 20.19.0`), HTTPS-only, zero docker.sock/SSH |
| REQ-002 | MUST | PASS | `src/config/inventory.ts:L270` | `tests/unit/configInventory.test.ts:L55` | Wave 1 — Single/multi-account split-credential `*_env` config |
| REQ-003 | MUST | PASS | `src/security/fileGuard.ts:L96` | `tests/unit/securityFoundation.test.ts:L60` | Wave 1 — POSIX `0600`, anti-symlink, atomic writes, exit `6` on cleartext |
| REQ-004 | MUST | PASS | `src/security/validators.ts:L25` | `tests/unit/securityFoundation.test.ts:L126` | Wave 1 — Strict validators, ReDoS-safe regexes, HTTPS webhook URLs, `SEC-17` |
| REQ-005 | MUST | PASS | `src/security/redactor.ts:L106` | `tests/unit/securityFoundation.test.ts:L246` | Wave 1 — Fail-closed recursive `SEC-06`/`SEC-10` redactor |
| REQ-006 | MUST | PASS | `src/security/ssrfGuard.ts:L412` | `tests/unit/securityFoundation.test.ts:L297` | Wave 1 — Allowlist HTTPS `:443`, anti-SSRF DNS, air-gap offline mode |
| REQ-007 | MUST | PASS | `src/client/hubAuth.ts:L128` | `tests/unit/clientHubOci.test.ts:L125` | Wave 1 — Single-flight `/v2/auth/token`, proactive refresh, scoped OCI Bearer |
| REQ-008 | MUST | PASS | `src/client/rateLimiter.ts:L64` | `tests/unit/clientHubOci.test.ts:L202` | Wave 1 — Rate-limit tracker, `429 Retry-After` backoff, circuit breaker |
| REQ-009 | MUST | PASS | `src/client/endpoints.ts:L42` | `tests/unit/clientHubOci.test.ts:L79` | Wave 1 — Hard local block `RETIRED_ENDPOINT_FORBIDDEN` on Dec-2023 routes (normalized) |
| REQ-010 | MUST | PASS | `src/client/hubClient.ts:L264` | `tests/unit/clientHubOci.test.ts:L348` | Wave 1 — Bounded auto-pagination (`<= 500`) & compact `<= 16 KiB` envelopes |
| REQ-011 | MUST | PASS | `src/client/ociClient.ts:L387` | `tests/unit/clientHubOci.test.ts:L385` | Wave 1 — OCI Registry v2 multi-arch manifest/digest/attestation inspect |
| REQ-012 | MUST | PASS | `src/services/repoService.ts:L114` | `tests/protocol/mcpSdkContract.test.ts:L142` | Wave 2 — Repositories CRUD, private-by-default, `D4` privacy & `D5` delete guards |
| REQ-013 | MUST | PASS | `src/services/tagService.ts:L49` | `tests/protocol/mcpSdkContract.test.ts:L142` | Wave 2 — Tags & immutable tags lifecycle + per-item batch status |
| REQ-014 | MUST | PASS | `src/services/tokenOrgService.ts:L118` | `tests/protocol/mcpSdkContract.test.ts:L142` | Wave 2 — Webhooks, PATs/OATs, org groups/members, audit logs, plan gating |
| REQ-015 | MUST | PASS | `src/security/guardrails.ts:L73` | `tests/unit/guardrailsAndSafeMode.test.ts:L44` | Wave 2 — Read-only default (`sre-ro`) & layered write enablement |
| REQ-016 | MUST | PASS | `src/security/guardrails.ts:L94` | `tests/unit/guardrailsAndSafeMode.test.ts:L44` | Wave 2 — Layered guardrails `D1`–`D8` (incl. non-overridable `D7`) |
| REQ-017 | MUST | PASS | `src/security/safeMode.ts:L178` | `tests/unit/guardrailsAndSafeMode.test.ts:L185` | Wave 2 — HMAC-SHA256 Hybrid Safe Mode (`TTL <= 300s`, `timingSafeEqual`, anti-replay) |
| REQ-018 | MUST | PASS | `src/services/pruneService.ts:L243` | `tests/unit/guardrailsAndSafeMode.test.ts:L315` | Wave 2 — Policy-driven `hub_prune_tags_plan` (`max_delete <= 100`, D1–D3/D8) |
| REQ-019 | MUST | PASS | `src/mcp/server.ts:L106` | `tests/protocol/mcpSdkContract.test.ts:L62` | Wave 2 — 36 tools (`19/28/35/36`), 4 resources, 4 prompts over `InMemoryTransport` |
| REQ-020 | MUST | PASS | `src/services/postureService.ts:L187` | `tests/unit/secOpsAndCompliance.test.ts:L47` | Wave 2 + v1.1.0 — `HUB-SEC-001..016` (`postureRules.ts`), Ops-11X digest/N-1 verifier, verified drift, SARIF 2.1.0 `0600` |
| REQ-021 | MUST | PASS | `src/http/streamableServer.ts:L122` | `tests/unit/httpStreamable.test.ts:L277` | Wave 3 — Hardened Stateless Streamable HTTP, RBAC/JWT, OSHP, `/healthz`, `/metrics` |
| REQ-022 | MUST | PASS | `src/cli.ts:L433` | `tests/unit/cliCommands.test.ts:L82` | Wave 3 — 13 CLI subcommands (incl. `plan`), `QA-CLI-TTY-01`, `--json`/`--quiet-ok <= 512 B`, exit `6` |
| REQ-023 | SHOULD | PASS | `src/cli/doctor.ts:L172` | `tests/unit/cliCommands.test.ts:L247` | Wave 3 — SSRF-guarded `doctor --live` update check & `upgrade` |
| REQ-024 | MUST | PASS | `scripts/qa.sh:L1` | `tests/unit/schemaDrift.test.ts:L87` | Wave 1–3 + v1.1.0 — Rule Zero Docker QA (`perFile >= 95%` incl. `src/index.ts`, `MSI >= 80%`, `0` Trivy/audit, CALM) |
| REQ-025 | MUST | PASS | `server.json:L1` | `tests/unit/schemaDrift.test.ts:L16` | Wave 3 + v1.1.0 — `package.json` (`mcpName`) + `server.json` + `schemas/dockerhub-endpoints-v2.json` + CALM parity |
| REQ-026 | MUST | PASS | `scripts/publicar-mcp.sh:L1` | `tests/integration/scriptsAndInfra.test.ts:L1` | Wave 3 + v1.1.0 — Sovereign `publicar-mcp.sh` (0600 safe `.env`, clean `main`) + `smoke-npmjs-install.sh` (symlink + HTTP) |
| REQ-027 | MUST | PASS | `src/security/pathConfinement.ts:L1` | `tests/unit/httpStreamable.test.ts:L277` | v1.1.0 — HTTP `DOCKERHUB_DATA_DIR` confinement, `dockerhub:mutate` file gate, batch `400`, persistent server account bundles |
| REQ-028 | MUST | PASS | `src/security/ssrfGuard.ts:L183` | `tests/integration/networkRealWorld.test.ts:L1` | v1.1.0 — `undici.Agent` DNS pinning, `307` auth-strip, chunked streaming cap, multi-arch child config |
| REQ-029 | MUST | PASS | `src/security/safePlanJournal.ts:L1` | `tests/integration/cliSubprocessReal.test.ts:L1` | v1.1.0 — Portable HMAC plans, `0600` anti-replay journal, `plan execute`, symlink `realpathSync`, non-TTY `serve` |
| REQ-030 | MUST | PASS | `src/cli/entry.ts:L1` | `tests/unit/trimodalInvariants.test.ts:L1` | v1.1.0 — Real-world subprocess/network/scripts suites + L13 trimodal & L14 PBT/fuzzing + `src/index.ts` coverage |
