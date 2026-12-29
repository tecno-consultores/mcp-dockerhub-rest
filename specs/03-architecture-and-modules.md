<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Spec 03: Arquitectura Modular, Cliente Dual Hub/OCI y Contratos de Transporte

- **Relacionado con:** [mcp-dockerhub-rest-v1-core.spec.md](mcp-dockerhub-rest-v1-core.spec.md) · [02-dockerhub-api-coverage-and-tools.md](02-dockerhub-api-coverage-and-tools.md)
- **Runtime:** TypeScript estricto sobre Node.js `>= 20.19.0` (ESM, `fetch` nativo de Node/Undici, `node:crypto`, cero dependencias pesadas innecesarias).
- **Límites QA-11X:** `CC <= 5`, Cognitiva `<= 5`, `max-params <= 4`, `max-depth <= 3`, cobertura `perFile: true >= 95%`.

---

## 1. Arquitectura de Alto Nivel

```mermaid
flowchart TD
    Agent["AI Agent / MCP Client / Human CLI"] --> Entry["cli.ts + cli/entry.ts (13 Subcommands + Symlink + TTY Anti-Hang)"]
    Entry --> Stdio["@modelcontextprotocol/sdk StdioServerTransport"]
    Entry --> Http["http/streamableServer.ts (Auth + RBAC/JWT + OSHP + Persistent Bundles + /metrics)"]
    Entry --> DirectCli["cli/commands/* (--json / --quiet-ok)"]

    Stdio --> Registry["mcp/toolRegistry.ts + toolsRead/Write (36 Tools · 4 Profiles · Zod · Envelopes)"]
    Http --> Registry
    Registry --> Guard["security/guardrails.ts + safeMode.ts + safePlanJournal.ts (D1-D8 + HMAC 0600)"]
    DirectCli --> Guard

    Guard --> Services["services/* (repos, tags, prune, immutable, webhooks, tokens/OAT, orgs, postureRules, snapshotHelper)"]
    Services --> HubClient["client/hubClient.ts (Single-Flight /v2/auth/token · RateLimit · CircuitBreaker)"]
    Services --> OciClient["client/ociClient.ts (Scoped auth.docker.io Bearer · Multi-Arch Child Config · 401/429/CB)"]
    Services --> LocalStore["security/fileGuard.ts + pathConfinement.ts (0600 + DOCKERHUB_DATA_DIR)"]

    HubClient --> NetGuard["security/ssrfGuard.ts + ipRange.ts (undici.Agent DNS Pinning · 307 Strip · Chunked Cap · Offline)"]
    OciClient --> NetGuard
    Services --> Redactor["security/redactor.ts (SEC-06 / SEC-10 Fail-Closed Recursive Scrub)"]

    NetGuard --> HubAPI["https://hub.docker.com/v2"]
    NetGuard --> OciAuth["https://auth.docker.io/token"]
    NetGuard --> OciReg["https://registry-1.docker.io/v2"]
    NetGuard --> OciCdn["Signed OCI Blob CDNs (307, Authorization stripped)"]
```

---

## 2. Estructura de Directorios (`src/`)

```text
src/
├── index.ts                      # Exports públicos para pruebas y arranque programático
├── cli.ts                        # Entrypoint CLI (QA-CLI-TTY-01, rechazo de flags secretos)
├── version.ts                    # Versión del paquete y metadatos de build
├── config/
│   ├── env.ts                    # Carga y validación de variables DOCKERHUB_*
│   ├── inventory.ts              # Inventario multi-cuenta YAML/JSON 0600 (solo *_env)
│   └── profiles.ts               # Definición de los 4 perfiles (sre-ro, release-ops, admin-ops, full)
├── security/
│   ├── errors.ts                 # Jerarquía tipada DockerHubError con exitCode CLI
│   ├── fileGuard.ts              # Verificación POSIX <=0600, anti-symlink, escrituras atómicas, assertNoCleartextSecrets
│   ├── pathConfinement.ts        # Confinamiento DOCKERHUB_DATA_DIR y gate RBAC HTTP para archivos locales
│   ├── ipRange.ts                # Clasificación IPv4/IPv6 BigInt 128-bit, IPv4-mapped, TEST-NET, NAT64 y CIDR
│   ├── validators.ts             # Regex estrictas (namespace, repo, tag, digest, UUID, webhook slug, ReDoS guard)
│   ├── redactor.ts               # Redactor fail-closed SEC-06/SEC-10 (claves exactas + PAT/OAT/JWT/URL)
│   ├── ssrfGuard.ts              # Allowlist HTTPS :443, undici.Agent DNS pinning, strip 307, streaming cap, offline
│   ├── guardrails.ts             # Motor D1-D8 (repos protegidos, latest/SemVer/N-1, inmutables, D7 JWT/UUID)
│   ├── safePlanJournal.ts        # Diario persistente chmod 0600 anti-replay con evicción por TTL
│   ├── safeMode.ts               # Planificador y verificador HMAC-SHA256 in-memory + portable cross-process
│   └── auditLog.ts               # Escritor NDJSON 0600 resistente a symlinks
├── client/
│   ├── endpoints.ts              # Mapa central de endpoints oficiales + bloqueo de rutas retiradas
│   ├── circuitBreaker.ts         # Máquina CLOSED -> OPEN -> HALF_OPEN por cuenta
│   ├── rateLimiter.ts            # Rastreador X-RateLimit-* / RateLimit-* y backoff 429 acotado
│   ├── hubAuth.ts                # Single-flight POST /v2/auth/token + caché JWT + extracción jti/token_uuid
│   ├── hubClient.ts              # Cliente REST Docker Hub v2 + paginación automática acotada (results/logs)
│   └── ociClient.ts              # Cliente OCI Registry v2 (401/429/CB + resolución config hijo multi-arch)
├── services/
│   ├── types.ts                  # Contratos compartidos ServiceContext / AccountBundle / Hub records
│   ├── accountService.ts         # whoami, accounts, search_public (SEC-17), rate_limits
│   ├── repoService.ts            # CRUD repos, README, privacidad, delete-plan, sanitización pública SEC-17
│   ├── tagService.ts             # Listado/detalle tags, inspección OCI, comparación, delete-plan estricto
│   ├── pruneService.ts           # Motor determinista de poda gobernada (keep_last, age, regex, N-1, D8)
│   ├── immutableService.ts       # Consulta, verificación y actualización de immutable tags
│   ├── webhookService.ts         # Listado paginado, creación HTTPS/SSRF-safe, delete-plan e historial
│   ├── tokenOrgService.ts        # PATs/OATs (org), grupos/miembros de org, permisos repo-grupo, audit logs
│   ├── postureRules.ts           # 16 reglas puras deterministas HUB-SEC-001..016
│   ├── postureService.ts         # Orquestador SecOps con hidratación de repos y verificador Ops-11X N-1/digest
│   ├── snapshotHelper.ts         # Canonización, firma/verificación SHA-256 + Ed25519 y comparación de drift
│   ├── complianceService.ts      # Instantáneas de drift 0600 y exportador SARIF 2.1.0 + .sha256 portable
│   └── safePlanExecutor.ts       # Ejecutor verificado HMAC in-memory y portable cross-process
├── mcp/
│   ├── outputEnvelope.ts         # Envoltorio dual redactado con tope exacto UTF-8 <= maxBytes
│   ├── server.ts                 # Ensamblaje McpServer y buildAccountBundles compartido en HTTP
│   ├── toolRegistry.ts           # Registro filtrado por perfil + Zod schemas + anotaciones MCP
│   ├── toolsRead.ts              # Definición de las 22 herramientas de lectura / análisis
│   ├── toolsWrite.ts             # Definición de las 14 herramientas de mutación / Safe Mode
│   ├── resources.ts              # 4 recursos dockerhub://* (endpoints-catalog cargado desde schemas/)
│   └── prompts.ts                # 4 prompts sop_* sanitizados contra SEC-17
├── http/
│   ├── auth.ts                   # Static Bearer >=32, RBAC YAML 0600 (sin secretos), local ES256/RS256 JWT + nbf
│   ├── middleware.ts             # Host/CIDR IPv4+IPv6 allowlist, 6 OWASP OSHP, evicción DualRateLimiter
│   ├── metrics.ts                # Métricas Prometheus RED normalizadas y escapadas + cuotas por cuenta
│   └── streamableServer.ts       # Stateless Streamable HTTP (sharedBundles, batch 400, error guard 500)
├── utils/
│   └── compact.ts                # Helpers exactOptionalPropertyTypes (definedFields) y orden UTF-16 (compareCodeUnits)
└── cli/
    ├── entry.ts                  # Detección symlink-safe (realpathSync) y keep-alive HTTP/non-TTY stdio
    ├── format.ts                 # Dual-UX tabla/clave-valor humana vs --json / --quiet-ok <= 512 B
    ├── doctor.ts                 # Diagnóstico local/live (Hub + OCI) + update check + purge npx cache
    └── commands/                 # Adaptadores finos (lifecycle.ts, operations.ts incl. plan execute)
```

---

## 3. Ciclo de Vida de Autenticación y Resiliencia

### 3.1 Docker Hub API v2 (`hubAuth.ts`)
1. Intercambia `{ "identifier": "<username_or_org>", "secret": "<pat_or_oat>" }` en `POST https://hub.docker.com/v2/auth/token`.
2. **Single-Flight Coalescing:** Si 5 llamadas concurrentes expiran a la vez, solo se ejecuta `1` petición `POST /v2/auth/token` y las demás esperan la misma `Promise`.
3. **Refresco Proactivo:** Decodifica `exp` del JWT (solo lectura de payload, sin loguear el token) y refresca `60s` antes de expirar.
4. **Reintento Único `401`:** Si una llamada recibe `401`, invalida la caché una sola vez y reintenta; si vuelve a fallar `401`/`403`, devuelve error estructurado `AUTH_FAILED` / `INSUFFICIENT_SCOPE` con indicación exacta del permiso PAT/OAT requerido (`Read, Write, Delete` o scope OAT).

### 3.2 OCI Registry v2 (`ociClient.ts`)
1. Solicita token Bearer de alcance mínimo en `GET https://auth.docker.io/token?service=registry.docker.io&scope=repository:<ns>/<repo>:pull` usando `Authorization: Basic` con el PAT/OAT (o anónimo si la cuenta está configurada como pública).
2. Cacha el token por `(account, repo, scope)` respetando `expires_in`.
3. Captura en cada `HEAD`/`GET` de manifiestos las cabeceras `RateLimit-Limit`, `RateLimit-Remaining` y `Docker-Content-Digest` para alimentar `hub_get_rate_limits` y `hub_verify_ops11x_digest`.
4. Jamás descarga capas de imagen (`application/vnd.oci.image.layer.*`); únicamente lee manifiestos/índices y opcionalmente el blob JSON de configuración (`<= 256 KiB`).

### 3.3 Inventario Multi-Cuenta (`0600`, solo `*_env`)

Ejemplo de `~/.config/mcp-dockerhub-rest/accounts.yaml` (`chmod 0600`):

```yaml
version: 1
default_account: personal
accounts:
  personal:
    username: sinfallas
    token_env: DOCKERHUB_PERSONAL_PAT
    account_type: personal
    default_namespace: sinfallas
    allow_writes: false
    protected_repos:
      - "sinfallas/base-ops-11x"
      - "sinfallas/qa-11x-hub-*"
  org-release:
    username: tecnoconsultores
    token_env: DOCKERHUB_ORG_OAT
    account_type: organization
    default_namespace: tecnoconsultores
    allow_writes: true
    protected_repos:
      - "tecnoconsultores/prod-*"
```

---

## 4. Contrato de Sobre Dual (`outputEnvelope.ts`) y Economía de Tokens

Toda respuesta MCP se construye con un sobre compacto y determinista (`<= 16 KiB` por defecto):

```json
{
  "ok": true,
  "account": "personal",
  "data": {
    "repository": "sinfallas/base-ops-11x",
    "items": [
      {
        "name": "1.1.2",
        "digest": "sha256:ff909ad9...",
        "size_mb": 142.4,
        "architectures": ["linux/amd64"],
        "last_updated": "2026-12-22T14:10:00Z",
        "last_pulled": "2026-12-23T18:45:00Z",
        "immutable": true
      }
    ],
    "total_count": 12
  },
  "rate_limit": {
    "hub": {
      "remaining": 178,
      "limit": 180,
      "resetAt": "2026-12-24T01:40:00Z"
    }
  },
  "meta": {
    "duration_ms": 184,
    "truncated": false
  }
}
```
