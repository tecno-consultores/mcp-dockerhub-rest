<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Security Policy — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](SECURITY.es.md)

## Security Architecture

- **Zero `docker.sock` & Zero SSH:** Interacts exclusively via HTTPS (`:443`) against official Docker Hub endpoints (`hub.docker.com`, `auth.docker.io`, `registry-1.docker.io`). Never mounts `/var/run/docker.sock`, never shells out to `docker`, and never implicitly reads `~/.docker/config.json`.
- **Read-Only Default:** Starts in `sre-ro` profile with `DOCKERHUB_ALLOW_WRITES=false`.
- **Zero Cleartext Secrets:** Multi-account inventories MUST have POSIX permissions `<= 0600` (anti-symlink enforced) and reference credentials strictly via environment variable names (`*_env`). Cleartext CLI secret flags (`--token`, `--pat`, `--password`, `--secret`) fail closed with exit code `6`.
- **Fail-Closed Redaction (`SEC-06` / `SEC-10`):** Recursively scrubs `secret`, `token`, `access_token`, `refresh_token`, `password`, `authorization`, `webhook_secret`, `pat`, `oat`, JWTs, Bearer headers, and `dckr_pat_*` / `dckr_oat_*` patterns before any output or log leaves the process.
- **Layered Guardrails (`D1`–`D8`) & Hybrid Safe Mode:** Automatic protection for `latest`, SemVer release tags, immutable tags, `N-1` rollback digests (`OPS-BACKUP-BEFORE-MUTATE-01`), non-overridable self-token lock (`D7`), independent opt-in latches for repository deletion and token/org mutations, and HMAC-SHA256 signed plans (`TTL <= 300s`).
- **Strict Upstream Allowlist & Air-Gap Mode:** Rejects non-HTTPS URLs, redirects to untrusted hosts, and private/link-local DNS resolutions; `DOCKERHUB_OFFLINE=true` fails closed on all external calls.

## Reporting a Vulnerability

Report security issues privately to `soporte@tecnoconsultores.net`. Do not open public issues containing live tokens, credentials, or exploit payloads.
