<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Security Policy — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](SECURITY.es.md)

## Security Architecture

- **Zero `docker.sock` & Zero SSH:** Interacts exclusively via HTTPS (`:443`) against official Docker Hub endpoints (`hub.docker.com`, `auth.docker.io`, `registry-1.docker.io`), signed OCI blob CDNs (`307` redirects with `Authorization`/`Cookie` stripped), and optional `registry.npmjs.org` update checks. Never mounts `/var/run/docker.sock`, never shells out to `docker`, and never implicitly reads `~/.docker/config.json`.
- **Read-Only Default:** Starts in `sre-ro` profile with `DOCKERHUB_ALLOW_WRITES=false`.
- **Zero Cleartext Secrets:** Multi-account inventories and HTTP RBAC YAML files MUST have POSIX permissions `<= 0600` (anti-symlink enforced), contain zero cleartext secret keys or `dckr_pat_*`/`dckr_oat_*`/JWT values, and reference credentials strictly via environment variable names (`*_env`). Cleartext CLI secret flags (`--token`, `--pat`, `--oat`, `--password`, `--secret`) fail closed with exit code `6`.
- **Fail-Closed Redaction (`SEC-06` / `SEC-10`):** Recursively scrubs `secret`, `token`, `access_token`, `refresh_token`, `password`, `authorization`, `cookie`, `api_key`, `webhook_secret`, `signing_secret`, `pat`, `oat`, JWTs, Bearer headers, and `dckr_pat_*` / `dckr_oat_*` patterns before any output, error, SARIF file, or log leaves the process.
- **Layered Guardrails (`D1`–`D8`) & Portable Hybrid Safe Mode:** Automatic protection for `latest`, SemVer release tags, immutable tags, `N-1` rollback digests (`OPS-BACKUP-BEFORE-MUTATE-01`), non-overridable self-token lock (`D7` via `DOCKERHUB_TOKEN_UUID` / JWT `jti`), independent opt-in latches for repository deletion and token/org mutations, HMAC-SHA256 signed plans (`TTL <= 300s`), and a persistent `chmod 0600` anti-replay journal (`DOCKERHUB_PLAN_JOURNAL_FILE`).
- **Streamable HTTP File Confinement & Batch Rejection:** Over `serve --transport http`, all local file I/O (`hub_export_compliance_sarif`, `hub_diff_namespace_state`, baselines, keys) is strictly confined to explicit `DOCKERHUB_DATA_DIR` (fail-closed if unset), requires `dockerhub:mutate`/`dockerhub:admin` for writes, rejects JSON-RPC batch arrays (`400`), enforces IPv4/IPv6 CIDR and Host allowlists, and verifies JWT `nbf`/`exp`/`iss`/`aud`.
- **Anti-SSRF DNS Pinning & Air-Gap Mode:** Uses `undici.Agent` with validating `connect.lookup` to block TOCTOU DNS rebinding, private/loopback/link-local/TEST-NET/NAT64/IPv4-mapped IPv6 addresses, untrusted redirect targets, and oversized `Transfer-Encoding: chunked` streams; `DOCKERHUB_OFFLINE=true` fails closed on all external calls.

## Reporting a Vulnerability

Report security issues privately to `soporte@tecnoconsultores.net`. Do not open public issues containing live tokens, credentials, or exploit payloads.
