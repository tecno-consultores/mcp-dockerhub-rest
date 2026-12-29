<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Spec 05: Pirámide de Pruebas QA-11X Enterprise y Plan de Laboratorio Ground-Truth

- **Relacionado con:** [mcp-dockerhub-rest-v1-core.spec.md](mcp-dockerhub-rest-v1-core.spec.md) · `TESTING.md`
- **Regla Cero:** 100 % de linters, typechecks, suites unitarias/integración/mutación y escaneos se ejecutan dentro de Docker no-root efímero serializado (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `--network none` offline).

---

## 1. Matriz de Verificación Enterprise (Olas 1–3)

| Capa | Herramienta / Comando | Umbral Obligatorio |
| :--- | :--- | :--- |
| **L1 — Estático & Secretos** | `eslint` (`0` warnings), `prettier --check`, `trivy fs --scanners secret,misconfig` | `0` errores, `0` warnings, `0` secretos |
| **L2 — Tipos & Complejidad** | `tsc --noEmit` (estricto), ESLint `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`, `max-params <= 4`, `max-depth <= 3` | `100%` PASS |
| **L3 — Unitaria & Seguridad** | `vitest` con cobertura `v8` (`perFile: true`, incluyendo `src/index.ts`) | `>= 95%` líneas, sentencias, ramas y funciones en **cada archivo** |
| **L5 — Protocolo MCP & Integración Real** | `InMemoryTransport` + `Client` del SDK MCP (`QA-CONTRACT-SDK-01`), subprocesos reales vía symlink CLI + HTTP/stdio + cross-process Safe Mode (`cliSubprocessReal.test.ts`), red real timeout/307/chunked/DNS-rebinding (`networkRealWorld.test.ts`) y pruebas conductuales de scripts (`scriptsAndInfra.test.ts`) | `36/36` tools, `4/4` resources, `4/4` prompts, trazabilidad literal `REQ-001..REQ-030` |
| **L8 — Mutación** | Stryker Mutator sobre `27` módulos críticos (`src/security/*`, `src/config/{env,inventory}.ts`, `src/client/{endpoints,circuitBreaker,rateLimiter}.ts`, `src/services/{pruneService,safePlanExecutor,snapshotHelper,webhookService,postureRules,postureService}.ts`, `src/http/{auth,middleware,metrics,streamableServer}.ts`, `src/mcp/outputEnvelope.ts`) | **`MSI >= 80%`** |
| **L13 — Trimodal & Frontera Runtime** | `tests/unit/trimodalInvariants.test.ts` (estados Virgin/Nominal/Degraded + verificación estricta de que `dist/**/*.js` solo importe dependencias declaradas en `package.json#dependencies`) | `100%` PASS |
| **L14 — Property-Based, Metamórfico & Fuzzing** | `tests/unit/propertyAndFuzz.test.ts` (PRNG determinista con semilla: fuzzing de validadores, redacción no mutante `SEC-06`, paridad metamórfica IPv4/`::ffff:`, invariancia de canonización JSON/HMAC, límite exacto UTF-8 `<= maxBytes` y grafos D2/D3) | `100%` PASS |
| **Seguridad Supply Chain & Pack** | `pnpm audit --prod --audit-level=high`, Trivy CVE, `pnpm pack --dry-run` + smoke aislado del `.tgz` vía symlink (`QA-DOCKER-LOCK-01`, `QA-CLI-TTY-01`) | `0` HIGH/CRITICAL, CLI `--help` exit `0` en `<= 5s` |
| **Arquitectura & Conformidad** | `validate_calm_architecture`, `audit_test_pyramid_gaps`, `audit_security_stig_owasp`, `certify_11x_gate` | `0` `MUST` pendientes (`30/30` PASS) |

---

## 2. Doble Local Sin Mocks Frágiles (`FakeDockerHubServer`)

Para cumplir la regla Anti-Silo y `QA-MOCK-PARITY-01` sin depender de internet ni de cuentas reales en CI offline (`--network none`), Wave 1 construye `tests/helpers/fakeDockerHubServer.ts` que simula con fidelidad HTTP real (anclado a capturas sanitizadas reales de Docker Hub API v2 y `registry-1.docker.io`):

1. **Hub API v2 Simulator:** `/v2/auth/token` (JWT con `exp` real, expiración forzada para probar refresco single-flight y reintento `401`), `/v2/namespaces/{ns}/repositories`, `/tags`, `/immutabletags[/verify]`, `/webhooks[/history]`, `/access-tokens`, `/orgs/{org}/...`, `/auditlogs/{account}`, `/v2/search/repositories/`, cabeceras `X-RateLimit-*` e inyección determinista de `429 Retry-After` y `503`.
2. **OCI Registry v2 Simulator:** `/token` (Bearer con `scope`), `/v2/{ns}/{repo}/manifests/{ref}` (OCI Index multi-arch `amd64`/`arm64`, Manifest v2, `Docker-Content-Digest`, cabeceras `RateLimit-*`), `/blobs/{configDigest}` y `/referrers/{digest}`.
3. **Bloqueo de Rutas Retiradas:** Verifica que ninguna prueba ni herramienta llama jamás a `/delete-images`, `/images-summary` ni `/repositories/{repo}/images`.

---

## 3. Laboratorio Ground-Truth (`mcp-dockerhub-lab`, Operativo)

Siguiendo la paridad exacta con `mcp-proxmox-lab`, `mcp-mikrotik-lab` y `myapt-lab` (`QA-LAB-11X-STD`, Zero-Footprint SHA-256, `--network none`, `--json <= 2 KB`, `0` ANSI), el repositorio hermano dedicado `../mcp-dockerhub-lab` ejecuta **6 escenarios trimodales/adversariales**:

1. **Escenario A (Virgin / Unauthenticated):** Arranque en TTY (`QA-CLI-TTY-01`), rechazo de flags secretos en texto plano (exit `6`), inventario con permisos `0644` o symlink bloqueado (exit `6`), búsqueda pública/modo offline `DOCKERHUB_OFFLINE=true`.
2. **Escenario B (Nominal `sre-ro`):** Descubrimiento de repos, listado/comparación de tags, inspección de índice multi-arch OCI, verificación `hub_verify_ops11x_digest` (`N-1` presente) y exportación SARIF 2.1.0 `0600` + `.sha256`.
3. **Escenario C (Safe Mode Prune & `D1`–`D8`):** Intento de poda sobre repositorio protegido con `latest`, SemVer, `N-1` y tag inmutable; verificación de exclusiones, firma HMAC, rechazo por firma alterada/TTL expirado/replay, y ejecución limpia con verificación de estado posterior.
4. **Escenario D (Adversarial `D5`/`D6`/`D7` & SSRF):** Bloqueo de borrado de repositorio sin `DOCKERHUB_ALLOW_REPO_DELETE`, bloqueo no anulable de auto-revocación de token (`D7`), bloqueo de webhook apuntando a `http://169.254.169.254` / `127.0.0.1`, y bloqueo de rutas retiradas Dec-2023.
5. **Escenario E (Degraded / Rate-Limit / Circuit Breaker):** Respuestas `429 Retry-After`, expiración concurrente de JWT (single-flight), `503` consecutivo abriendo el *circuit breaker*, y degradación limpia `PLAN_FEATURE_UNAVAILABLE` en cuenta Personal consultando `auditlogs`.
6. **Escenario F (Hardened Streamable HTTP & `SEC-17`):** `POST /mcp` sin token (`401`), scope RBAC insuficiente (`403`), cuerpo `> 256 KiB` (`413`), cabeceras OWASP OSHP, neutralización Unicode/prompt injection en descripciones de repositorios públicos (`SEC-17`) y redacción total `SEC-06` en log NDJSON `0600`.

---

## 4. Contrato de Empaquetado y Publicación (`npmjs` + Official MCP Registry)

Siguiendo la Matriz de Distribución de Ops-11X (`npmjs`-only para Fleet MCPs, con paridad exacta respecto a `@sinfallas/mcp-nginx-proxy-manager`, `@sinfallas/mcp-proxmox-rest` y `@sinfallas/mcp-mikrotik-rest`):

### 4.1 Contrato de `package.json` (npmjs)
- `"name": "@sinfallas/mcp-dockerhub-rest"`
- `"mcpName": "io.github.tecno-consultores/mcp-dockerhub-rest"` *(requerido por Official MCP Registry para validar propiedad del paquete npm)*
- `"publishConfig": { "access": "public" }`
- `"type": "module"`, `"engines": { "node": ">=20.19.0" }`, `"bin": { "mcp-dockerhub-rest": "dist/cli.js" }`
- `"files"` (allowlist estricta — **jamás** incluir `specs/`, `tests/`, `.env*`, `reports/` ni fixtures):
  ```json
  [
    "dist",
    "assets/SKILL.md",
    "schemas/dockerhub-endpoints-v2.json",
    "README.md",
    "README.es.md",
    "LICENSE",
    "CHANGELOG.md",
    "CHANGELOG.es.md"
  ]
  ```

### 4.2 Contrato de `server.json` (Official MCP Registry)
Debe cumplir `$schema: "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"` con **`description <= 100` caracteres** y paridad exacta de versión frente a `package.json`, `architecture/mcp-dockerhub-rest.calm.json` y `dist/cli.js --version`:

```json
{
  "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
  "name": "io.github.tecno-consultores/mcp-dockerhub-rest",
  "title": "Docker Hub MCP (Zero-Trust Registry & Safe Mode)",
  "description": "Zero-trust MCP server for Docker Hub API v2 & OCI Registry v2 with Safe Mode pruning & SARIF.",
  "version": "1.1.0",
  "websiteUrl": "https://github.com/tecno-consultores/mcp-dockerhub-rest",
  "repository": {
    "url": "https://github.com/tecno-consultores/mcp-dockerhub-rest",
    "source": "github"
  },
  "packages": [
    {
      "registryType": "npm",
      "identifier": "@sinfallas/mcp-dockerhub-rest",
      "version": "1.1.0",
      "transport": { "type": "stdio" },
      "packageArguments": [
        { "type": "positional", "value": "serve" },
        { "type": "named", "name": "--stdio" }
      ],
      "environmentVariables": [
        { "name": "DOCKERHUB_USERNAME", "description": "Docker Hub username or organization identifier", "isRequired": false, "isSecret": false },
        { "name": "DOCKERHUB_TOKEN", "description": "Docker Hub Personal Access Token (PAT) or Organization Access Token (OAT)", "isRequired": false, "isSecret": true },
        { "name": "DOCKERHUB_INVENTORY_FILE", "description": "Optional chmod 0600 YAML/JSON multi-account inventory path (*_env refs only)", "isRequired": false, "isSecret": false },
        { "name": "DOCKERHUB_DEFAULT_NAMESPACE", "description": "Optional default Docker Hub namespace for repository operations", "isRequired": false, "isSecret": false },
        { "name": "DOCKERHUB_PROFILE", "description": "Scoped toolset profile: sre-ro (default), release-ops, admin-ops, or full", "isRequired": false, "isSecret": false, "default": "sre-ro" },
        { "name": "DOCKERHUB_ALLOW_WRITES", "description": "Global mutation gate (false by default; also requires per-account allow_writes: true)", "isRequired": false, "isSecret": false, "default": "false" },
        { "name": "DOCKERHUB_DATA_DIR", "description": "Explicit base directory confining SARIF/snapshot/baseline file I/O (required fail-closed over Streamable HTTP)", "isRequired": false, "isSecret": false }
      ]
    }
  ]
}
```

### 4.3 Publicación Soberana Local (`scripts/publicar-mcp.sh` + Guardas `G1`/`G2`/`G4`)
1. **Cero publicación en GitHub Actions:** CI ejecuta solo verificación en solo lectura (`permissions: contents: read`).
2. **Script local en Docker no-root:** `scripts/publicar-mcp.sh [--dry-run] [--registry] [--registry-only]` ejecutado sobre imagen base pineada `@sha256:` con binario `mcp-publisher` verificado por SHA-256 (`amd64`/`arm64`).
3. **Verificación obligatoria antes de publicar:**
   - **Paridad de manifiestos:** `package.json` == `server.json.version` == `server.json.packages[0].version` == `architecture/mcp-dockerhub-rest.calm.json` == `dist/cli.js --version` (`tests/unit/schemaDrift.test.ts`).
   - **Guarda `G1`:** Preservar `## [Unreleased]` encima del nuevo release en `CHANGELOG.md` y `CHANGELOG.es.md`.
   - **Guarda `G2`:** `pnpm pack` limpio + prueba de instalación en limpio (`scripts/smoke-npmjs-install.sh`) verificando `dist/cli.js --version`, `doctor --offline --json` y `0` archivos `.env`/`specs/`/`tests/` en el tarball.
   - **Guarda `G4`:** Escaneo de secretos `./scripts/verificar-secretos.sh` sobre `git ls-files` (`0` hallazgos).
   - **Secuencia de publicación:** (1) `mygit release plan/notes/tag`, (2) `git push` tras aprobación humana, (3) `./scripts/publicar-mcp.sh --dry-run`, (4) `./scripts/publicar-mcp.sh --registry` (publica en `npmjs.org` con 2FA/token granular y registra `server.json` en `registry.modelcontextprotocol.io`), (5) `./scripts/smoke-npmjs-install.sh`.
