<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Spec 05: Pirámide de Pruebas QA-11X Enterprise y Plan de Laboratorio Ground-Truth

- **Relacionado con:** [mcp-dockerhub-rest-v1-core.spec.md](mcp-dockerhub-rest-v1-core.spec.md) · [TESTING.md](../TESTING.md)
- **Regla Cero:** 100 % de linters, typechecks, suites unitarias/integración/mutación y escaneos se ejecutan dentro de Docker no-root efímero serializado (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `--network none` offline).

---

## 1. Matriz de Verificación Enterprise (Olas 1–3)

| Capa | Herramienta / Comando | Umbral Obligatorio |
| :--- | :--- | :--- |
| **L1 — Estático & Secretos** | `eslint` (`0` warnings), `prettier --check`, `trivy fs --scanners secret,misconfig` | `0` errores, `0` warnings, `0` secretos |
| **L2 — Tipos & Complejidad** | `tsc --noEmit` (estricto), ESLint `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`, `max-params <= 4`, `max-depth <= 3` | `100%` PASS |
| **L3 — Unitaria & Seguridad** | `vitest` con cobertura `v8` (`perFile: true`) | `>= 95%` líneas, sentencias, ramas y funciones en **cada archivo** |
| **L5 — Protocolo MCP & Doble Simulado** | `InMemoryTransport` + `Client` del SDK MCP (`QA-CONTRACT-SDK-01`) contra `FakeDockerHubServer` local (HTTP loopback aislado en memoria/socket dentro de Docker `--network none`) | `36/36` tools, `4/4` resources, `4/4` prompts, trazabilidad literal `REQ-001..REQ-024` |
| **L8 — Mutación** | Stryker Mutator sobre `src/security/*`, `src/client/*`, `src/services/pruneService.ts`, `src/http/auth.ts`, `src/mcp/outputEnvelope.ts` | **`MSI >= 80%`** |
| **Seguridad Supply Chain & Pack** | `pnpm audit --prod --audit-level=high`, Trivy CVE, `pnpm pack --dry-run` + smoke aislado del `.tgz` (`QA-DOCKER-LOCK-01`, `QA-CLI-TTY-01`) | `0` HIGH/CRITICAL, CLI `--help` exit `0` en `<= 5s` |
| **Arquitectura & Conformidad** | `validate_calm_architecture`, `.agents/scripts/verify_spec_conformance.py`, `certify_11x_gate` | `0` `MUST` pendientes al cerrar v1 |

---

## 2. Doble Local Sin Mocks Frágiles (`FakeDockerHubServer`)

Para cumplir la regla Anti-Silo y `QA-MOCK-PARITY-01` sin depender de internet ni de cuentas reales en CI offline (`--network none`), Wave 1 construye `tests/helpers/fakeDockerHubServer.ts` que simula con fidelidad HTTP real (anclado a capturas sanitizadas reales de Docker Hub API v2 y `registry-1.docker.io`):

1. **Hub API v2 Simulator:** `/v2/auth/token` (JWT con `exp` real, expiración forzada para probar refresco single-flight y reintento `401`), `/v2/namespaces/{ns}/repositories`, `/tags`, `/immutabletags[/verify]`, `/webhooks[/history]`, `/access-tokens`, `/orgs/{org}/...`, `/auditlogs/{account}`, `/v2/search/repositories/`, cabeceras `X-RateLimit-*` e inyección determinista de `429 Retry-After` y `503`.
2. **OCI Registry v2 Simulator:** `/token` (Bearer con `scope`), `/v2/{ns}/{repo}/manifests/{ref}` (OCI Index multi-arch `amd64`/`arm64`, Manifest v2, `Docker-Content-Digest`, cabeceras `RateLimit-*`), `/blobs/{configDigest}` y `/referrers/{digest}`.
3. **Bloqueo de Rutas Retiradas:** Verifica que ninguna prueba ni herramienta llama jamás a `/delete-images`, `/images-summary` ni `/repositories/{repo}/images`.

---

## 3. Plan de Laboratorio Ground-Truth (`mcp-dockerhub-lab`, Ola 3)

Siguiendo la paridad exacta con `mcp-proxmox-lab`, `mcp-mikrotik-lab` y `myapt-lab` (`QA-LAB-11X-STD`, Zero-Footprint SHA-256, `--network none`, `--json <= 2 KB`, `0` ANSI), el repositorio hermano futuro `tecno-consultores/mcp-dockerhub-lab` ejecutará al menos **6 escenarios trimodales/adversariales**:

1. **Escenario A (Virgin / Unauthenticated):** Arranque en TTY (`QA-CLI-TTY-01`), rechazo de flags secretos en texto plano (exit `6`), inventario con permisos `0644` o symlink bloqueado (exit `6`), búsqueda pública/modo offline `DOCKERHUB_OFFLINE=true`.
2. **Escenario B (Nominal `sre-ro`):** Descubrimiento de repos, listado/comparación de tags, inspección de índice multi-arch OCI, verificación `hub_verify_ops11x_digest` (`N-1` presente) y exportación SARIF 2.1.0 `0600` + `.sha256`.
3. **Escenario C (Safe Mode Prune & `D1`–`D8`):** Intento de poda sobre repositorio protegido con `latest`, SemVer, `N-1` y tag inmutable; verificación de exclusiones, firma HMAC, rechazo por firma alterada/TTL expirado/replay, y ejecución limpia con verificación de estado posterior.
4. **Escenario D (Adversarial `D5`/`D6`/`D7` & SSRF):** Bloqueo de borrado de repositorio sin `DOCKERHUB_ALLOW_REPO_DELETE`, bloqueo no anulable de auto-revocación de token (`D7`), bloqueo de webhook apuntando a `http://169.254.169.254` / `127.0.0.1`, y bloqueo de rutas retiradas Dec-2023.
5. **Escenario E (Degraded / Rate-Limit / Circuit Breaker):** Respuestas `429 Retry-After`, expiración concurrente de JWT (single-flight), `503` consecutivo abriendo el *circuit breaker*, y degradación limpia `PLAN_FEATURE_UNAVAILABLE` en cuenta Personal consultando `auditlogs`.
6. **Escenario F (Hardened Streamable HTTP & `SEC-17`):** `POST /mcp` sin token (`401`), scope RBAC insuficiente (`403`), cuerpo `> 256 KiB` (`413`), cabeceras OWASP OSHP, neutralización Unicode/prompt injection en descripciones de repositorios públicos (`SEC-17`) y redacción total `SEC-06` en log NDJSON `0600`.
