<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Spec 02: Cobertura de Docker Hub API v2 + OCI Registry v2/v1.1, Catálogo de 37 Herramientas MCP, Perfiles y CLI

- **Relacionado con:** [mcp-dockerhub-rest-v1-core.spec.md](mcp-dockerhub-rest-v1-core.spec.md)
- **Superficie objetivo:** Docker Hub REST API v2 (`https://hub.docker.com/v2`) + Docker Hub OCI Registry v2 (`https://auth.docker.io` / `https://registry-1.docker.io/v2`)

---

## 1. Análisis de la API de Docker Hub: Qué Incluimos en v1 y Qué Prohibimos

### 1.1 Rutas Retiradas — Prohibidas Localmente (`RETIRED_ENDPOINT_FORBIDDEN`)

Docker Hub retiró definitivamente el 11 de diciembre de 2023 las rutas heredadas de *Advanced Image Management*. El cliente HTTP bloquea localmente estas rutas para evitar fallos `404` o código muerto:

| Ruta Retirada | Motivo | Reemplazo en v1 |
| :--- | :--- | :--- |
| `POST /v2/namespaces/{ns}/delete-images` | Retirada (dic 2023) | Borrado gobernado por tag (`DELETE /v2/namespaces/{ns}/repositories/{repo}/tags/{tag}`) + verificación previa de digests compartidos (`D8`) |
| `GET /v2/namespaces/{ns}/repositories/{repo}/images` | Retirada (dic 2023) | `GET /v2/namespaces/{ns}/repositories/{repo}/tags` + inspección OCI en `registry-1.docker.io/v2/{ns}/{repo}/manifests/{ref}` |
| `GET /v2/namespaces/{ns}/repositories/{repo}/images-summary` | Retirada (dic 2023) | Agregación local determinista sobre `tags` + `manifests` |
| `GET /v2/namespaces/{ns}/repositories/{repo}/images/{digest}/tags` | Retirada (dic 2023) | Índice inverso `digest -> tags[]` construido sobre listado de tags |

### 1.2 Mapa Completo de Endpoints Vivos Cubiertos en v1

| Dominio | Método y Endpoint Oficial | Tipo de Token Soportado | Notas Operativas |
| :--- | :--- | :--- | :--- |
| **Auth Hub** | `POST /v2/auth/token` | PAT / OAT (`identifier` + `secret`) | Devuelve JWT Bearer de corta duración; preferido sobre `/v2/users/login/` |
| **Auth OCI** | `GET https://auth.docker.io/token?service=registry.docker.io&scope=repository:{ns}/{repo}:pull` | PAT / OAT / Anónimo | Scope mínimo `pull` (nunca `push`/`delete` en operaciones de lectura) |
| **OCI Manifest** | `HEAD` / `GET https://registry-1.docker.io/v2/{ns}/{repo}/manifests/{ref}` | Bearer OCI | `Docker-Content-Digest`, índice multi-arch, `RateLimit-Limit` / `RateLimit-Remaining` |
| **OCI Config Blob** | `GET https://registry-1.docker.io/v2/{ns}/{repo}/blobs/{configDigest}` | Bearer OCI | Solo blob JSON pequeño de config (`<= 256 KiB`) para labels/env/entrypoint; jamás capas de FS |
| **OCI Referrers** | `GET https://registry-1.docker.io/v2/{ns}/{repo}/referrers/{digest}` | Bearer OCI | Detección de SBOM / firmas Cosign / BuildKit attestations (fail-soft si `404`) |
| **Búsqueda Pública** | `GET /v2/search/repositories/` | Anónimo / Bearer | `query`, `page`, `page_size`, `is_official`, `is_automated` |
| **Repositorios** | `GET /v2/namespaces/{ns}/repositories` | PAT / OAT | Listado paginado por namespace |
| **Repositorios** | `POST /v2/namespaces/{ns}/repositories` | PAT / OAT (`repo:admin`) | Crear repo (`is_private: true` por defecto en nuestra herramienta) |
| **Repositorios** | `GET /v2/namespaces/{ns}/repositories/{repo}` | PAT / OAT / Anónimo (públicos) | Metadatos, README, privacidad, contadores, estado inmutabilidad |
| **Repositorios** | `PATCH /v2/namespaces/{ns}/repositories/{repo}` | PAT / OAT (`repo:write`) | Actualizar `description`, `full_description` (README) y metadatos |
| **Repositorios** | `POST /v2/namespaces/{ns}/repositories/{repo}/privacy` *(o `PATCH` `is_private`)* | PAT / OAT (`repo:admin`) | Cambio de privacidad (Safe Mode obligatorio al pasar `private -> public`) |
| **Repositorios** | `DELETE /v2/namespaces/{ns}/repositories/{repo}` | PAT / OAT (`repo:admin` + delete) | Protegido por `D5` (`DOCKERHUB_ALLOW_REPO_DELETE=true`) + Safe Mode HMAC |
| **Tags** | `GET` / `HEAD /v2/namespaces/{ns}/repositories/{repo}/tags` | PAT / OAT / Anónimo | Listado paginado con plataformas, tamaños, `last_updated`, `tag_last_pulled` |
| **Tags** | `GET` / `HEAD /v2/namespaces/{ns}/repositories/{repo}/tags/{tag}` | PAT / OAT / Anónimo | Detalle completo de tag + imágenes por arquitectura |
| **Tags** | `DELETE /v2/namespaces/{ns}/repositories/{repo}/tags/{tag}` | PAT (`Read, Write, Delete`) / OAT (`tag:admin`) | Solo ejecutable vía `hub_execute_safe_plan` tras superar `D1`–`D8` |
| **Immutable Tags** | `PATCH /v2/namespaces/{ns}/repositories/{repo}/immutabletags` | PAT / OAT (`repo:admin`) | Activar/desactivar y definir reglas regex de inmutabilidad |
| **Immutable Tags** | `POST /v2/namespaces/{ns}/repositories/{repo}/immutabletags/verify` | PAT / OAT (`repo:read`) | Verificar impacto de reglas de inmutabilidad sin mutar |
| **Webhooks** | `GET` / `POST` / `DELETE /v2/repositories/{ns}/{repo}/webhooks[/{slug}]` | PAT (`Delete`) / OAT (`webhook:edit`) | URLs estrictamente `https://` + anti-SSRF + redacción de secretos en URL |
| **Webhooks History** | `GET /v2/repositories/{ns}/{repo}/webhooks/{slug}/history` | PAT / OAT | Diagnóstico de entregas recientes de webhooks |
| **PATs** | `GET` / `POST` / `DELETE {uuid}` `/v2/access-tokens` | PAT (con permiso cuenta) | Inventario en `admin-ops` (redactado); mutación tras cerrojo `D6` + bloqueo `D7` |
| **OATs** | `GET` / `POST` / `DELETE {id}` `/v2/orgs/{org}/access-tokens` | Org Owner / OAT admin | Activado con parámetro opcional `org`; solo Team/Business (`PLAN_FEATURE_UNAVAILABLE` en Personal) |
| **Org & Grupos** | `GET /v2/orgs/{org}/members`, `GET /v2/orgs/{org}/groups` | Org Member / OAT | Lectura en `admin-ops`; asignación repo-grupo (`POST/PATCH/DELETE .../repositories/{ns}/{repo}/groups[/{id}]`) tras `D6` |
| **Audit Logs** | `GET /v2/auditlogs/{account}` | Org Owner / Audit scope | Lectura paginada en `sre-ro`; degradación limpia `PLAN_FEATURE_UNAVAILABLE` en cuentas Personal |

> **Nota sobre compatibilidad de rutas:** Donde Docker Hub mantenga únicamente rutas `/v2/repositories/{ns}/{repo}/webhooks...`, el cliente encapsula el enrutamiento en `src/client/endpoints.ts` para no dispersar paths en los servicios de negocio.

---

## 2. Catálogo de 36 Herramientas MCP y 4 Perfiles

### 2.1 Perfiles de Herramientas (`DOCKERHUB_PROFILE`, defecto `sre-ro`)

| Perfil | Total Tools | Mutaciones | Destructivas / Safe Mode | Caso de Uso Principal |
| :--- | :-: | :---: | :---: | :--- |
| **`sre-ro`** *(default)* | `19` | No | No | Diagnóstico, búsqueda, inspección OCI, auditoría SecOps, verificación Ops-11X `N-1`, SARIF |
| **`release-ops`** | `28` | Sí (repos/README/tags/webhooks/inmutabilidad) | Solo vía Safe Mode HMAC (tags/prune/webhooks) | Flujos diarios de CI/CD, releases, sincronización README y poda gobernada de tags |
| **`admin-ops`** | `35` | Sí (+ privacidad, repos, tokens, org/grupos) | Safe Mode + cerrojos `D4`/`D5`/`D6` + `D7` | Administración de cuentas, rotación de tokens y gobierno de repositorios/equipos |
| **`full`** | `36` | Todas | Todas las capas `D1`–`D8` activas | Perfil completo (agrega `hub_delete_repository_plan` explícitamente en la superficie expuesta) |

### 2.2 Tabla Completa de las 36 Herramientas

| # | Herramienta | Categoría | Perfil Mínimo | Modo | Anotaciones MCP (`RO/Destr/Idemp`) |
| :-: | :--- | :--- | :--- | :--- | :---: |
| 1 | `hub_whoami` | Account & Quota | `sre-ro` | Read | `T / F / T` |
| 2 | `hub_list_accounts` | Account & Quota | `sre-ro` | Read | `T / F / T` |
| 3 | `hub_search_public` | Discovery | `sre-ro` | Read | `T / F / T` |
| 4 | `hub_get_rate_limits` | Account & Quota | `sre-ro` | Read | `T / F / T` |
| 5 | `hub_list_repositories` | Repositories | `sre-ro` | Read | `T / F / T` |
| 6 | `hub_get_repository` | Repositories | `sre-ro` | Read | `T / F / T` |
| 7 | `hub_create_repository` | Repositories | `release-ops` | Write | `F / F / F` |
| 8 | `hub_update_repository` | Repositories | `release-ops` | Write | `F / F / T` |
| 9 | `hub_set_repository_privacy` | Repositories | `admin-ops` | Write / Safe Mode (`D4`) | `F / T / T` |
| 10 | `hub_delete_repository_plan` | Repositories | `full` | Safe Plan (`D5`) | `T / F / T` |
| 11 | `hub_list_tags` | Tags & OCI | `sre-ro` | Read | `T / F / T` |
| 12 | `hub_get_tag` | Tags & OCI | `sre-ro` | Read | `T / F / T` |
| 13 | `hub_inspect_oci_manifest` | Tags & OCI | `sre-ro` | Read | `T / F / T` |
| 14 | `hub_compare_tags` | Tags & OCI | `sre-ro` | Read | `T / F / T` |
| 15 | `hub_delete_tag_plan` | Tags & Prune | `release-ops` | Safe Plan (`D1`–`D3`,`D8`) | `T / F / T` |
| 16 | `hub_prune_tags_plan` | Tags & Prune | `release-ops` | Safe Plan (`D1`–`D3`,`D8`) | `T / F / T` |
| 17 | `hub_inspect_safe_plan` | Safe Mode | `release-ops` | Read | `T / F / T` |
| 18 | `hub_execute_safe_plan` | Safe Mode | `release-ops` | Execute Signed Plan | `F / T / F` |
| 19 | `hub_get_immutable_tags` | Immutable Tags | `sre-ro` | Read | `T / F / T` |
| 20 | `hub_verify_immutable_tags` | Immutable Tags | `sre-ro` | Read (Dry-Run API) | `T / F / T` |
| 21 | `hub_update_immutable_tags` | Immutable Tags | `release-ops` | Write | `F / F / T` |
| 22 | `hub_list_webhooks` | Webhooks | `sre-ro` | Read | `T / F / T` |
| 23 | `hub_get_webhook_history` | Webhooks | `sre-ro` | Read | `T / F / T` |
| 24 | `hub_create_webhook` | Webhooks | `release-ops` | Write (`HTTPS` + SSRF) | `F / F / F` |
| 25 | `hub_delete_webhook_plan` | Webhooks | `release-ops` | Safe Plan | `T / F / T` |
| 26 | `hub_list_access_tokens` | Tokens & Orgs | `admin-ops` | Read (Redacted) | `T / F / T` |
| 27 | `hub_create_access_token` | Tokens & Orgs | `admin-ops` | Write (`D6`) | `F / F / F` |
| 28 | `hub_revoke_access_token_plan` | Tokens & Orgs | `admin-ops` | Safe Plan (`D6`,`D7`) | `T / F / T` |
| 29 | `hub_list_org_groups` | Tokens & Orgs | `admin-ops` | Read | `T / F / T` |
| 30 | `hub_list_org_members` | Tokens & Orgs | `admin-ops` | Read | `T / F / T` |
| 31 | `hub_manage_repo_group_access` | Tokens & Orgs | `admin-ops` | Write (`D6`) | `F / F / T` |
| 32 | `hub_list_audit_logs` | SecOps & Audit | `sre-ro` | Read | `T / F / T` |
| 33 | `hub_audit_security_posture` | SecOps & Audit | `sre-ro` | Read (`HUB-SEC-001..016`) | `T / F / T` |
| 34 | `hub_verify_ops11x_digest` | Ops-11X Gate | `sre-ro` | Read (`N-1` + `@sha256:`) | `T / F / T` |
| 35 | `hub_diff_namespace_state` | SecOps & Drift | `sre-ro` | Read / `0600` Snapshot | `T / F / T` |
| 36 | `hub_export_compliance_sarif` | SecOps & Audit | `sre-ro` | Local `0600` SARIF 2.1.0 | `T / F / T` |

> **Nota sobre `hub_execute_safe_plan`:** Aunque se expone desde `release-ops`, **cada acción interna del plan verifica su propio perfil mínimo y cerrojo** (por ejemplo, un plan `delete_repository` falla en `release-ops` aunque esté bien firmado si el servidor no está en `full` + `DOCKERHUB_ALLOW_REPO_DELETE=true`).

---

## 3. Recursos MCP (`4`) y Prompts Operativos (`4`)

### Recursos (`dockerhub://`)
1. `dockerhub://accounts` — Inventario redactado de cuentas configuradas, modo RO/RW, perfil activo y estado de *circuit breaker*.
2. `dockerhub://guardrails` — Estado vivo de guardrails `D1`–`D8`, repositorios protegidos y cerrojos opt-in.
3. `dockerhub://endpoints-catalog` — Catálogo offline curado de endpoints soportados y lista de endpoints retirados bloqueados.
4. `dockerhub://rate-limits` — Instantánea de presupuesto `X-RateLimit-*` (Hub API) y `RateLimit-*` (OCI pulls).

### Prompts (`sop_*`, entradas sanitizadas anti-`SEC-17`)
1. `sop_safe_tag_pruning` — Procedimiento guiado: `hub_list_tags` → `hub_get_immutable_tags` → `hub_prune_tags_plan` → revisión humana → `hub_execute_safe_plan`.
2. `sop_ops11x_release_gate` — Verificación pre-despliegue Ops-11X: `hub_verify_ops11x_digest` + `hub_inspect_oci_manifest` (multi-arch & attestations) + `hub_audit_security_posture`.
3. `sop_repository_hardening` — Auditoría de namespace (`HUB-SEC-001..016`), activación de *immutable tags* y exportación SARIF 2.1.0.
4. `sop_token_rotation_audit` — Inventario de PATs/OATs inactivos o sobre-privilegiados respetando `D7` (cero auto-revocación).

---

## 4. Subcomandos CLI Agent-First (`13` Subcomandos)

Misma base de código (`src/`) con Dual-UX (tabla/resumen compacto humano o `--json` minificado + `--quiet-ok <= 512 B`):

| Subcomando | Propósito |
| :--- | :--- |
| `serve [--stdio \| --transport http]` | Arranca el servidor MCP (`stdio` o Stateless Streamable HTTP endurecido). Sin flags sobre TTY imprime ayuda y sale `0` (`QA-CLI-TTY-01`); sobre pipe no-TTY inicia `stdio`. |
| `doctor [--live] [--offline] [--json]` | Verifica versión Node, permisos `0600` del inventario, conectividad Hub y OCI, validez del token, cuotas y check opcional de actualización npmjs. |
| `init-inventory --output <path>` | Genera plantilla YAML `0600` multi-cuenta usando solo referencias `*_env`. |
| `install-skill [--target auto \| --dir <path>]` | Instala el `SKILL.md` empaquetado (`< 16 KB`) en el IDE/agente (detecta IDE en `--target auto`; falla `exit 2` ante targets desconocidos). |
| `mcp-config [--client auto\|antigravity\|claude\|cursor\|vscode\|windsurf]` | Imprime el bloque JSON de configuración MCP (`servers` en VS Code, `mcpServers` en los demás) sin secretos en texto plano. |
| `repo <ls\|get\|create\|update\|privacy\|delete-plan>` | Gestión directa de repositorios desde consola o CI. |
| `tag <ls\|get\|inspect\|compare\|delete-plan\|immutable>` | Gestión e inspección de tags, manifiestos OCI multi-arch e inmutabilidad (`--verify`, `--disable`, `--rules`). |
| `prune <ns/repo> [--keep-last N] [--older-than D] [--execute <plan-file>]` | Poda gobernada con `--dry-run` implícito, firma HMAC portable y diario anti-replay `0600`. |
| `plan execute <plan-file>` | Ejecuta cualquier plan Safe Mode firmado (`delete_tag`, `prune_tags`, `delete_repository`, `delete_webhook`, `revoke_access_token`, `make_repository_public`) entre procesos CLI usando `DOCKERHUB_PLAN_SIGNING_SECRET` + diario `0600`. |
| `audit <namespace> [--sarif <path>] [--baseline <file>] [--ops11x-ref <ns/repo@sha256:...>]` | Auditoría `HUB-SEC-001..016` (exit `5` si `fail > 0`), verificación Ops-11X (`--required-platforms`, `--rollback-digest`) y exportación SARIF 2.1.0 `0600`. |
| `export-compliance <namespace> --out <file.sarif>` | Exportación directa de postura SARIF 2.1.0 + `.sha256` portable (basename) para `qa-11x-hub`. |
| `upgrade [--dry-run] [--offline] [--cache-only] [--sync-skill]` | Asistente de actualización segura, limpieza real de caché `~/.npm/_npx` y sincronización opcional de `SKILL.md`. |
| `completion <bash\|zsh\|fish>` | Generador de autocompletado shell. |
