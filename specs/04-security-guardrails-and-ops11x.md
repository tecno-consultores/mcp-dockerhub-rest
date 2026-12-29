<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Spec 04: Seguridad, Guardrails `D1`–`D8`, Hybrid Safe Mode y Contratos Ops-11X

- **Relacionado con:** [mcp-dockerhub-rest-v1-core.spec.md](mcp-dockerhub-rest-v1-core.spec.md) · `architecture/mcp-dockerhub-rest.calm.json`
- **Alineación:** 5 Leyes Constitucionales de `Ops-11X` + Controles STIG/OWASP de `QA-11X` (`SEC-06`, `SEC-09`, `SEC-10`, `SEC-17`).

---

## 1. Cadena de Guardrails en Capas (`D1`–`D8`)

Todas las operaciones mutantes y destructivas atraviesan de forma determinista el pipeline `src/security/guardrails.ts` antes de emitir cualquier petición `POST`/`PATCH`/`DELETE`:

| ID | Guardrail | Regla de Aplicación | ¿Anulable? |
| :-: | :--- | :--- | :---: |
| **`D1`** | **Repositorios y Namespaces Protegidos** | Evalúa `DOCKERHUB_PROTECTED_REPOS` (env + inventario, soporte de comodines `*`). Bloquea borrado de repositorios y borrado masivo de tags en repositorios protegidos. | Solo borrado de tags no protegidos con `allow_protected_repo_prune: true` dentro del plan |
| **`D2`** | **Retención `latest`, SemVer y Digest `N-1`** | Protege automáticamente el tag `latest`, tags que cumplan SemVer estable (`^v?\d+\.\d+\.\d+$`) y el digest distinto `N-1` más reciente inmediatamente anterior al último release (`OPS-BACKUP-BEFORE-MUTATE-01`). | Solo con banderas explícitas por plan (`allow_delete_latest`, `allow_delete_semver`, `allow_delete_n_minus_1`) registradas en auditoría |
| **`D3`** | **Pre-Chequeo de *Immutable Tags*** | Antes de planificar cualquier borrado de tags, consulta la política de *immutable tags* del repositorio y excluye automáticamente los tags que coincidan con reglas activas (`skipped_protected[].reason = "D3_IMMUTABLE_TAG"` en poda masiva; bloqueo `GUARDRAIL_BLOCKED` en `hub_delete_tag_plan`). | No (debe modificarse primero la política de inmutabilidad) |
| **`D4`** | **Protección contra Exposición Pública Accidental** | Cambiar visibilidad `private -> public` exige perfil `admin-ops` + plan firmado Hybrid Safe Mode con advertencia explícita del número de tags y pulls que quedarán públicos. | No (siempre exige Safe Mode al pasar a público) |
| **`D5`** | **Cerrojo de Borrado de Repositorios** | Eliminar un repositorio entero (`hub_delete_repository_plan`) permanece bloqueado por defecto. Exige simultáneamente perfil `full`, `DOCKERHUB_ALLOW_REPO_DELETE=true`, `allow_writes=true` en la cuenta y confirmación del slug exacto `namespace/repository` dentro del plan HMAC. | Solo mediante opt-in explícito `DOCKERHUB_ALLOW_REPO_DELETE=true` |
| **`D6`** | **Cerrojos de Tokens y Organizaciones** | Crear/revocar PATs/OATs exige `DOCKERHUB_ALLOW_TOKEN_MUTATIONS=true`; modificar equipos/grupos/permisos de org exige `DOCKERHUB_ALLOW_ORG_MUTATIONS=true`. | Solo mediante opt-in explícito |
| **`D7`** | **Bloqueo de Auto-Revocación del Token Activo** | Impide revocar o eliminar el token PAT/OAT que coincide con la sesión en ejecución (comparando `DOCKERHUB_TOKEN_UUID` / `token_uuid_env`, el claim JWT `jti`/`token_uuid` si Docker Hub lo incluye o `is_current_session`). | **NO ANULABLE** (hard lock permanente) |
| **`D8`** | **Análisis de Digests Compartidos** | Antes de borrar un tag, verifica si su `@sha256:` es compartido por otro tag protegido (`latest`, SemVer, `N-1`) y emite advertencia estructurada `SHARED_DIGEST_WITH_PROTECTED_TAG` en el plan para que el operador distinga des-etiquetado de pérdida de imagen. | Informativo obligatorio en el plan |

---

## 2. Hybrid Safe Mode (Planes Firmados HMAC-SHA256)

Toda operación destructiva sigue un protocolo obligatorio de **2 fases** (nunca borrado en un solo paso):

1. **Fase 1 — Planificación (Solo Lectura / Dry-Run):**
   - Herramientas: `hub_delete_tag_plan`, `hub_prune_tags_plan`, `hub_delete_repository_plan`, `hub_delete_webhook_plan`, `hub_revoke_access_token_plan`, `hub_set_repository_privacy` (cuando `is_private: false`).
   - Evalúa `D1`–`D8` contra el estado vivo de Docker Hub, aplica tope `max_delete <= 100` en poda masiva, calcula `estimated_reclaim_bytes` y emite un objeto JSON canónico firmado con `HMAC-SHA256`:
     ```json
     {
       "plan_id": "plan_01J...",
       "version": 1,
       "account": "personal",
       "action": "prune_tags",
       "repository": "sinfallas/base-ops-11x",
       "targets": [
         { "id": "dev-2026-09-01", "digest": "sha256:...", "size_bytes": 149210112 }
       ],
       "skipped_protected": [
         { "target": "latest", "reason": "D2_PROTECTED_LATEST" },
         { "target": "1.1.2", "reason": "D3_IMMUTABLE_TAG" },
         { "target": "1.1.1", "reason": "D2_PROTECTED_N_MINUS_1" }
       ],
       "warnings": [],
       "estimated_reclaim_bytes": 149210112,
       "issued_at": "2026-12-24T01:40:00Z",
       "expires_at": "2026-12-24T01:45:00Z",
       "signature": "hmac-sha256:..."
     }
     ```
2. **Fase 2 — Ejecución (`hub_execute_safe_plan`):**
   - Verifica `DOCKERHUB_ALLOW_WRITES=true`, `account.allow_writes=true`, perfil mínimo y cerrojos `D4`/`D5`/`D6`/`D7`.
   - Verifica `signature` con `crypto.timingSafeEqual` sobre la serialización canónica del plan.
   - Verifica `now <= expires_at` (`TTL <= 300s`) y que `plan_id` no haya sido consumido previamente (*anti-replay* en memoria y, para planes portables CLI con `DOCKERHUB_PLAN_SIGNING_SECRET`, en el diario persistente `chmod 0600` `DOCKERHUB_PLAN_JOURNAL_FILE` con evicción automática de entradas expiradas).
   - Ejecuta cada objetivo secuencialmente respetando *rate limits* y re-verificando `D1`, registra cada resultado individual en `results[]` (`{ target, status: "DELETED" | "FAILED" | "SKIPPED", http_status, error? }`) y escribe una entrada redactada en el log de auditoría NDJSON `0600`.
   - En Streamable HTTP, las lecturas/escrituras de archivos locales (`hub_export_compliance_sarif`, `hub_diff_namespace_state`) quedan confinadas fail-closed a `DOCKERHUB_DATA_DIR` con requisito de scope `dockerhub:mutate` para escrituras.
   - Si falla cualquier ítem, retorna `ok: false` con `partial_failure: true` (exit code `5` en CLI), jamás un falso `200 OK` global.

---

## 3. Auditoría de Postura SecOps (`HUB-SEC-001`..`HUB-SEC-016`)

`hub_audit_security_posture` evalúa 16 reglas deterministas sobre un namespace o repositorio y asigna `PASS`, `FAIL`, `WARN` o `SKIPPED` (jamás `PASS` sin evidencia):

| Regla | Severidad | Qué Verifica |
| :--- | :---: | :--- |
| `HUB-SEC-001` | HIGH | Repositorio contiene únicamente tag mutable `latest` sin tags versionados/inmutables |
| `HUB-SEC-002` | HIGH | Política de *Immutable Tags* desactivada en repositorio productivo/protegido |
| `HUB-SEC-003` | HIGH | Repositorio marcado como público cuando coincide con patrón sensible/interno o sin README |
| `HUB-SEC-004` | HIGH | Ausencia de digest distinto `N-1` retenido para rollback (`OPS-BACKUP-BEFORE-MUTATE-01`) |
| `HUB-SEC-005` | MEDIUM | Tags obsoletos/no descargados (`tag_last_pulled > 90 días` o nunca descargados con `> 30 días`) |
| `HUB-SEC-006` | MEDIUM | Acumulación excesiva de tags efímeros (`dev-*`, `pr-*`, `tmp-*`, `> 25` tags sin poda) |
| `HUB-SEC-007` | HIGH | Webhook apuntando a URL no HTTPS (`http://`), con userinfo incrustado (`https://user:pass@`) o con secretos/tokens visibles en query string |
| `HUB-SEC-008` | MEDIUM | Imagen publicada solo en una arquitectura (`linux/amd64` sin `linux/arm64` — aviso informativo) |
| `HUB-SEC-009` | MEDIUM | Manifiesto OCI sin etiquetas estándar `org.opencontainers.image.{source,revision,version}` |
| `HUB-SEC-010` | LOW | Ausencia de attestations / SBOM / firmas OCI detectables vía Referrers o índice BuildKit |
| `HUB-SEC-011` | HIGH | PAT/OAT activo sin fecha de expiración o con permisos `Delete`/`Admin` sobredimensionados |
| `HUB-SEC-012` | MEDIUM | PAT/OAT activo inactivo por `> 90 días` (por `last_used` o nunca usado con `created_at > 90 días`, cubriendo PATs y OATs de organización) |
| `HUB-SEC-013` | MEDIUM | Repositorio sin descripción corta ni README (`full_description` vacío) |
| `HUB-SEC-014` | LOW | Imagen supera umbral de tamaño configurado (`> 1024 MiB` comprimidos) |
| `HUB-SEC-015` | HIGH | Cuenta operando sin `DOCKERHUB_PROTECTED_REPOS` configurados estando `allow_writes=true` |
| `HUB-SEC-016` | MEDIUM | Desviación (*drift*) verificada criptográficamente (SHA-256 + Ed25519 opcional) frente a `baseline_file`; devuelve `SKIPPED` sin baseline real |

---

## 4. Contratos de Integración con Ops-11X y QA-11X (`0` Acoplamiento de Código)

1. **`OPS-IMG-SYNTHETIC-DIGEST` & `OPS-BACKUP-BEFORE-MUTATE-01` (`hub_verify_ops11x_digest`):**
   - Entrada: `repository` (`ns/repo`), `target_digest` (`sha256:...`), opcional `rollback_digest` (`sha256:...`) y `required_platforms[]`.
   - Salida determinista: confirma vía `HEAD`/`GET` OCI en `registry-1.docker.io` que `target_digest` existe en vivo, soporta todas las `required_platforms`, y que existe un `rollback_digest` (`N-1`) distinto y descargable en el registro.
2. **Exportación SARIF 2.1.0 (`hub_export_compliance_sarif`):**
   - Genera reporte SARIF 2.1.0 redactado (`SEC-06`) con `ruleId: "HUB-SEC-NNN"`, ubicación lógica `dockerhub://<namespace>/<repository>[:<tag>]`, severidad mapeada (`error`/`warning`/`note`) y archivo hermano `<file>.sarif.sha256` con permisos `0600` (listo para ingestión en `qa-11x-hub` y `ops-11x`).
3. **Respeto a `OPS-RULE-ZERO` y `OPS-ZERO-CLEARTEXT-SECRETS-01`:**
   - Cero montaje de `/var/run/docker.sock`, cero archivos `.env` en Git, redacción `SEC-06`/`SEC-10` fail-closed y `SEC-17` (neutralización Unicode/NFKC en nombres y descripciones leídas de repositorios públicos antes de presentarlas en prompts MCP).
