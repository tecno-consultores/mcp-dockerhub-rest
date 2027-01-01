<!-- SPDX-License-Identifier: MIT -->
<!-- QA-11X Enterprise Governance -->

# AI Agent Directives & Technical Governance — `mcp-dockerhub-rest`

<!-- QA_11X_MCP_CONNECTOR_START -->
## QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `mcp-dockerhub-rest` enforces **Enterprise QA-11X** (stacks: `node-backend`, tier: `enterprise`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Language Policy:** Interact in the user's prompt language; commits, code, CLI help/output/JSON keys, and canonical root docs (`README.md`, `CHANGELOG.md`, `ROADMAP.md`, `TESTING.md`, `SECURITY.md`) are **English** with `.es.md` mirrors for primary human docs. Feature specs under `specs/` follow `specs/mcp-dockerhub-rest-v1-core.spec.md` (single language, no duplicated `.es.md` spec mirrors); keep `AGENTS.md` and `.agents/**` concise English.
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: enterprise | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3; `specsDir: "specs"`; `requireFeatureSpecs: true`; `/plan` reads `<=80L`; sync `CHANGELOG`/`TESTING`/`ROADMAP` pre-commit). Paths: `DOCS_ONLY` (`0` Docker), `MICRO_CHANGE` (`<=3` files), `FULL_11X` (`/plan` + approved `specs/*.spec.md` + `session_flight_recorder`).
- **Gates:** (1) **Rule Zero** — tests/linters/mutation/packaging in non-root ephemeral Docker (`run_ephemeral_qa`/`make`, serialized 1 container at a time; zero parallel subagent `docker run`; `--rm --restart=no --network none` offline); (2) **AST-First & Objective Critique** — `inspect_ast_blast_radius` before edits, skip praise, verify premises; (3) **`QA-TEST-SYNC-01`** — co-evolve unit (`>=95%` per-file), mutation (`MSI >= 80%`), protocol (`InMemoryTransport`), and integration suites; (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x` (caches; keep reports/images), local `git commit` only (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

## Domain Constitutional Boundaries (`@sinfallas/mcp-dockerhub-rest`)

- **Clean-Room MIT & Ops-11X Alignment:** 100% original TypeScript (`Node >= 20.19.0`) standalone sibling of `@sinfallas/mcp-proxmox-rest`, `@sinfallas/mcp-mikrotik-rest`, and `@sinfallas/mcp-nginx-proxy-manager` inside the Ops-11X family (`0` code coupling with `ops-11x`, `qa-11x`, or GPL siblings).
- **Zero `docker.sock`, Zero SSH, HTTPS-Only Upstream:** Communicate exclusively via HTTPS REST (`https://hub.docker.com/v2/...`, `https://auth.docker.io/token`, `https://registry-1.docker.io/v2/...`). NEVER mount `/var/run/docker.sock`, NEVER invoke `docker` CLI subprocesses, and NEVER read raw `~/.docker/config.json` automatically without explicit opt-in config.
- **Specs First (`SPEC-MCP-DOCKERHUB-V1-CORE` + `SPEC-V130-SBOM-DIFF-AND-OCI-OPTIN`):** Canonical EARS specs (`Status: APPROVED`, `REQ-001`..`REQ-033`) live at `specs/mcp-dockerhub-rest-v1-core.spec.md` and `specs/v130-sbom-diff-and-oci-optin.spec.md` (alongside supporting architecture, API catalog, security/guardrail, and QA/lab specs in `specs/`). Keep `spec_path` anchored in `session_flight_recorder` during feature/hardening work and never weaken `APPROVED` requirements.
- **Retired Docker Hub Endpoints Permanently Banned:** NEVER target retired Docker Hub Image Management routes (`/v2/namespaces/{ns}/delete-images`, `/v2/namespaces/{ns}/repositories/{repo}/images`, `/images-summary`, `/images/{digest}/tags`, removed Dec 2023). Prefer canonical `/v2/namespaces/{ns}/...` routes and `POST /v2/auth/token`.
- **Read-Only Default, Layered Guardrails (`D1`–`D8`) & Hybrid Safe Mode:** Start in `sre-ro` profile with `DOCKERHUB_ALLOW_WRITES=false`. Mutations require `DOCKERHUB_ALLOW_WRITES=true` + per-account `allow_writes: true` (+ RBAC scope over HTTP). Destructive operations (`delete_tag`, `prune_tags`, `delete_repository`, `delete_webhook`, `revoke_access_token`, `make_repository_public`) require HMAC-SHA256 signed plans (`TTL <= 300s`) + `--dry-run` preview + explicit approval, while protecting `latest`, immutable tags, `N-1` rollback digests (`OPS-BACKUP-BEFORE-MUTATE-01`), and self-token lockout (`D7`).
- **Fail-Closed Redaction (`SEC-06` / `SEC-10`):** Recursively scrub PATs (`dckr_pat_*`), OATs (`dckr_oat_*`), JWTs, Bearer tokens, passwords, `secret`, `token`, `access_token`, `refresh_token`, and webhook secrets before any MCP envelope, CLI output, log, or `0600` SARIF 2.1.0 file leaves the process.
