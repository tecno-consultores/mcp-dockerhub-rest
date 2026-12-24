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
    Agent["AI Agent / MCP Client / Human CLI"] --> Entry["cli.ts (12 Subcommands + TTY Anti-Hang)"]
    Entry --> Stdio["mcp/stdioTransport.ts"]
    Entry --> Http["http/streamableServer.ts (Auth + RBAC/JWT + OSHP + /metrics)"]
    Entry --> DirectCli["cli/commands/* (--json / --quiet-ok)"]

    Stdio --> Registry["mcp/toolRegistry.ts (36 Tools · 4 Profiles · Zod · Envelopes)"]
    Http --> Registry
    Registry --> Guard["security/guardrails.ts (D1-D8 + Hybrid Safe Mode HMAC)"]
    DirectCli --> Guard

    Guard --> Services["services/* (repos, tags, prune, immutable, webhooks, tokens, orgs, secops, ops11x)"]
    Services --> HubClient["client/hubClient.ts (Single-Flight /v2/auth/token · RateLimit · CircuitBreaker)"]
    Services --> OciClient["client/ociClient.ts (Scoped auth.docker.io Bearer · Manifests/Referrers)"]
    Services --> LocalStore["security/fileGuard.ts (0600 Inventory, SARIF 2.1.0, Drift, Audit NDJSON)"]

    HubClient --> NetGuard["security/ssrfGuard.ts (HTTPS :443 Allowlist · Anti-SSRF DNS · Offline Mode)"]
    OciClient --> NetGuard
    Services --> Redactor["security/redactor.ts (SEC-06 / SEC-10 Fail-Closed Recursive Scrub)"]

    NetGuard --> HubAPI["https://hub.docker.com/v2"]
    NetGuard --> OciAuth["https://auth.docker.io/token"]
    NetGuard --> OciReg["https://registry-1.docker.io/v2"]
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
│   ├── fileGuard.ts              # Verificación POSIX <=0600, O_NOFOLLOW/anti-symlink, escrituras atómicas
│   ├── validators.ts             # Regex estrictas (namespace, repo, tag, digest, UUID, ReDoS guard)
│   ├── redactor.ts               # Redactor fail-closed SEC-06/SEC-10 (claves exactas + PAT/OAT/JWT/URL)
│   ├── ssrfGuard.ts              # Allowlist HTTPS :443, DNS anti-SSRF, DOCKERHUB_OFFLINE=true
│   ├── guardrails.ts             # Motor D1-D8 (repos protegidos, latest/SemVer/N-1, inmutables, D7)
│   ├── safeMode.ts               # Planificador y verificador HMAC-SHA256 (TTL <=300s, anti-replay)
│   └── auditLog.ts               # Escritor NDJSON 0600 resistente a symlinks
├── client/
│   ├── endpoints.ts              # Mapa central de endpoints oficiales + bloqueo de rutas retiradas
│   ├── circuitBreaker.ts         # Máquina CLOSED -> OPEN -> HALF_OPEN por cuenta
│   ├── rateLimiter.ts            # Rastreador X-RateLimit-* / RateLimit-* y backoff 429 acotado
│   ├── hubAuth.ts                # Single-flight POST /v2/auth/token + caché JWT con refresco 60s antes
│   ├── hubClient.ts              # Cliente REST Docker Hub v2 + paginación automática acotada
│   └── ociClient.ts              # Cliente OCI Registry v2 (auth.docker.io + manifests/config/referrers)
├── services/
│   ├── accountService.ts         # whoami, accounts, search_public, rate_limits
│   ├── repoService.ts            # CRUD repos, README, privacidad, delete-plan
│   ├── tagService.ts             # Listado/detalle tags, inspección OCI, comparación, delete-plan
│   ├── pruneService.ts           # Motor determinista de poda gobernada (keep_last, age, regex, N-1)
│   ├── immutableService.ts       # Consulta, verificación y actualización de immutable tags
│   ├── webhookService.ts         # Listado, creación HTTPS/SSRF-safe, delete-plan e historial
│   ├── tokenOrgService.ts        # PATs/OATs, grupos/miembros de org, permisos repo-grupo, audit logs
│   ├── postureService.ts         # Motor de 16 reglas HUB-SEC-001..016 y verificación Ops-11X N-1/digest
│   └── complianceService.ts      # Instantáneas de drift (SHA-256/Ed25519) y exportador SARIF 2.1.0 0600
├── mcp/
│   ├── outputEnvelope.ts         # Envoltorio dual content + structuredContent redactado <= 16 KiB
│   ├── server.ts                 # Ensamblaje McpServer (tools, resources, prompts)
│   ├── toolRegistry.ts           # Registro filtrado por perfil + Zod schemas + anotaciones MCP
│   ├── resources.ts              # 4 recursos dockerhub://*
│   └── prompts.ts                # 4 prompts sop_* sanitizados contra SEC-17
├── http/
│   ├── auth.ts                   # Static Bearer >=32, RBAC YAML 0600, local ES256/RS256 JWT
│   ├── middleware.ts             # Host/CIDR allowlist, 6 cabeceras OWASP OSHP, 415/413/429
│   ├── metrics.ts                # Métricas Prometheus RED + cuotas rate-limit por cuenta
│   └── streamableServer.ts       # Servidor Stateless Streamable HTTP (POST /mcp, /healthz, /metrics)
└── cli/
    ├── format.ts                 # Dual-UX humano compacto vs --json minificado / --quiet-ok
    ├── doctor.ts                 # Diagnóstico local/live + update check SSRF-safe
    └── commands/                 # Adaptadores finos (repo, tag, prune, audit, lifecycle)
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
    "remaining": 178,
    "limit": 180,
    "reset_at": "2026-12-24T01:40:00Z"
  },
  "meta": {
    "duration_ms": 184,
    "truncated": false
  }
}
```
