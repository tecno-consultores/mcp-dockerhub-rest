---
name: dockerhub-operator
description: >-
  Zero-trust operator runbook for @sinfallas/mcp-dockerhub-rest. Enforces read-only sre-ro triage first,
  D1-D8 guardrails, HMAC-SHA256 Hybrid Safe Mode pruning, Ops-11X N-1/digest verification, and 0600 SARIF export.
---

# Docker Hub Registry Operator Runbook (`@sinfallas/mcp-dockerhub-rest`)

## Operating Rules

1. **Read-Only First (`sre-ro` default, 20 tools):** Start with `hub_whoami`, `hub_list_repositories`, `hub_list_tags`, `hub_inspect_oci_manifest`, `hub_compare_tags`, `hub_diff_sbom_attestations` (CycloneDX/SPDX/DSSE diff via OCI 1.1 Referrers/inline/tag fallback, `<= 2 MiB` cap), `hub_audit_security_posture`, and `hub_verify_ops11x_digest`. Opt-in extra OCI registries (GHCR, Zot, Harbor) require explicit `DOCKERHUB_OCI_EXTRA_REGISTRIES` (empty by default; HTTPS `:443` + SSRF-safe Bearer realm validation).
2. **Never Bypass Guardrails (`D1`–`D8`):** Respect `DOCKERHUB_ALLOW_WRITES=false`, per-account `allow_writes`, `DOCKERHUB_PROTECTED_REPOS` (`D1`), automatic `latest`/SemVer/`N-1` retention (`D2`), immutable tags (`D3`), `D4` privacy Safe Mode, `D5` repo-delete latch, `D6` token/org latches, non-overridable `D7` active-session self-token lock, and `D8` shared-digest warnings.
3. **Two-Phase Hybrid Safe Mode:** Always generate an HMAC-SHA256 signed plan (`TTL <= 300s`) via `hub_delete_tag_plan`, `hub_prune_tags_plan` (`max_delete <= 100`), `hub_delete_repository_plan`, `hub_delete_webhook_plan`, `hub_revoke_access_token_plan`, or `hub_set_repository_privacy(is_private: false)`, review `skipped_protected` and warnings with the operator, then execute via `hub_execute_safe_plan` (or cross-process CLI `mcp-dockerhub-rest plan execute <plan-file>` backed by `DOCKERHUB_PLAN_SIGNING_SECRET` + `0600` `DOCKERHUB_PLAN_JOURNAL_FILE` anti-replay journal).
4. **Ops-11X Pre-Deploy Gate:** Before deploying any image digest, call `hub_verify_ops11x_digest` to verify the target `@sha256:` exists in `registry-1.docker.io` (`OPS-IMG-SYNTHETIC-DIGEST`) and a distinct `N-1` rollback digest is retained (`OPS-BACKUP-BEFORE-MUTATE-01`).
5. **Zero Secrets, HTTP File Confinement & Zero `docker.sock`:** Never pass `--token`/`--pat`/`--oat`/`--password`/`--secret` CLI flags or store plaintext credentials in YAML; use environment variables or `chmod 0600` `*_env` inventories only. Over Streamable HTTP, set explicit `DOCKERHUB_DATA_DIR` (fail-closed if unset) to confine `hub_export_compliance_sarif` (`0600` SARIF 2.1.0 + portable `.sha256`) and `hub_diff_namespace_state` (`baseline_file` SHA-256 / Ed25519 verified).
