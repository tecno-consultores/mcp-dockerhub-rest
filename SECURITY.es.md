<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Política de Seguridad — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](SECURITY.md) · **Español**

## Arquitectura de Seguridad

- **Cero `docker.sock` y Cero SSH:** Opera exclusivamente por HTTPS (`:443`) contra endpoints oficiales de Docker Hub (`hub.docker.com`, `auth.docker.io`, `registry-1.docker.io`), CDNs firmadas de blobs OCI (redirecciones `307` eliminando `Authorization`/`Cookie`) y comprobaciones opcionales en `registry.npmjs.org`. Nunca monta `/var/run/docker.sock`, nunca invoca el binario `docker` ni lee implícitamente `~/.docker/config.json`.
- **Solo Lectura por Defecto:** Arranca en el perfil `sre-ro` con `DOCKERHUB_ALLOW_WRITES=false`.
- **Cero Secretos en Texto Plano:** Los inventarios multi-cuenta y archivos RBAC YAML HTTP DEBEN tener permisos POSIX `<= 0600` (anti-symlink), no contener claves ni valores `dckr_pat_*`/`dckr_oat_*`/JWT en texto plano, y referenciar credenciales únicamente mediante variables de entorno (`*_env`). Las banderas CLI con secretos en texto plano (`--token`, `--pat`, `--oat`, `--password`, `--secret`) fallan cerrado con código de salida `6`.
- **Redacción Fail-Closed (`SEC-06` / `SEC-10`):** Depura recursivamente `secret`, `token`, `access_token`, `refresh_token`, `password`, `authorization`, `cookie`, `api_key`, `webhook_secret`, `signing_secret`, `pat`, `oat`, JWTs, cabeceras Bearer y patrones `dckr_pat_*` / `dckr_oat_*` antes de emitir cualquier salida, error, archivo SARIF o log.
- **Guardrails `D1`–`D8` y Hybrid Safe Mode Portable:** Protección automática para `latest`, tags SemVer, tags inmutables, digests `N-1` (`OPS-BACKUP-BEFORE-MUTATE-01`), bloqueo no anulable contra auto-revocación del token activo (`D7` vía `DOCKERHUB_TOKEN_UUID` / JWT `jti`), cerrojos opt-in para borrado de repositorios y mutaciones de tokens/orgs, planes firmados con HMAC-SHA256 (`TTL <= 300s`) y diario persistente `chmod 0600` anti-replay (`DOCKERHUB_PLAN_JOURNAL_FILE`).
- **Confinamiento de Archivos HTTP y Rechazo Batch:** En `serve --transport http`, toda lectura/escritura local (`hub_export_compliance_sarif`, `hub_diff_namespace_state`, baselines, claves) queda confinada a `DOCKERHUB_DATA_DIR` (fail-closed si no está definido), exige `dockerhub:mutate`/`dockerhub:admin` para escribir, rechaza arrays JSON-RPC batch (`400`), aplica allowlists Host + CIDR IPv4/IPv6 y valida JWT `nbf`/`exp`/`iss`/`aud`.
- **DNS Pinning Anti-SSRF y Modo Air-Gap:** Usa `undici.Agent` con `connect.lookup` validado para bloquear *DNS rebinding* TOCTOU, IPs privadas/loopback/link-local/TEST-NET/NAT64/IPv4-mapped IPv6, destinos de redirección no permitidos y flujos `Transfer-Encoding: chunked` excesivos; `DOCKERHUB_OFFLINE=true` falla cerrado ante cualquier petición externa.

## Reporte de Vulnerabilidades

Reporta incidentes de seguridad de forma privada a `soporte@tecnoconsultores.net`. No abras issues públicos con tokens reales, credenciales o payloads de explotación.
