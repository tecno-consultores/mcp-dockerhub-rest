<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Política de Seguridad — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](SECURITY.md) · **Español**

## Arquitectura de Seguridad

- **Cero `docker.sock` y Cero SSH:** Opera exclusivamente por HTTPS (`:443`) contra endpoints oficiales de Docker Hub (`hub.docker.com`, `auth.docker.io`, `registry-1.docker.io`). Nunca monta `/var/run/docker.sock`, nunca invoca el binario `docker` ni lee implícitamente `~/.docker/config.json`.
- **Solo Lectura por Defecto:** Arranca en el perfil `sre-ro` con `DOCKERHUB_ALLOW_WRITES=false`.
- **Cero Secretos en Texto Plano:** Los inventarios multi-cuenta DEBEN tener permisos POSIX `<= 0600` (con protección anti-symlink) y referenciar credenciales únicamente por nombre de variable de entorno (`*_env`). Las banderas CLI con secretos en texto plano (`--token`, `--pat`, `--password`, `--secret`) fallan cerrado con código de salida `6`.
- **Redacción Fail-Closed (`SEC-06` / `SEC-10`):** Depura recursivamente `secret`, `token`, `access_token`, `refresh_token`, `password`, `authorization`, `webhook_secret`, `pat`, `oat`, JWTs, cabeceras Bearer y patrones `dckr_pat_*` / `dckr_oat_*` antes de emitir cualquier salida o log.
- **Guardrails `D1`–`D8` y Hybrid Safe Mode:** Protección automática para `latest`, tags SemVer, tags inmutables, digests `N-1` (`OPS-BACKUP-BEFORE-MUTATE-01`), bloqueo no anulable contra auto-revocación del token activo (`D7`), cerrojos opt-in para borrado de repositorios y mutaciones de tokens/orgs, y planes firmados con HMAC-SHA256 (`TTL <= 300s`).
- **Allowlist Estricta y Modo Air-Gap:** Rechaza URLs no HTTPS, redirecciones a hosts no permitidos y respuestas DNS privadas/link-local; `DOCKERHUB_OFFLINE=true` falla cerrado ante cualquier petición externa.

## Reporte de Vulnerabilidades

Reporta incidentes de seguridad de forma privada a `soporte@tecnoconsultores.net`. No abras issues públicos con tokens reales, credenciales o payloads de explotación.
