<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: `@sinfallas/mcp-dockerhub-rest` v1.3.0 — OCI v1.1 SBOM/Attestation Diffing & Opt-In Multi-Registry Allowlist

- **Spec-ID:** `SPEC-V130-SBOM-DIFF-AND-OCI-OPTIN`
- **Status:** `APPROVED`
- **Origin:** `FORWARD`
- **Scope:** `src/security/`, `src/config/`, `src/client/`, `src/services/`, `src/mcp/`, `src/cli/`, `schemas/`, `architecture/`, `package.json`, `server.json`, `stryker.config.json`, `tests/`
- **Updated:** `2027-01-01`
- **Authorization:** Approved by operator via Wave 4.2 execution directive.

---

## 1. Requirements (EARS)

- **REQ-031** `[MUST]` (`Event-driven`): WHEN `hub_diff_sbom_attestations` (or CLI `tag sbom-diff <ns/repo> <base-ref> <target-ref>`) is invoked, THE SYSTEM SHALL resolve `base_ref` and `target_ref` via OCI Distribution v2/v1.1 (discovering attestations from the OCI 1.1 Referrers API `GET /v2/{ns}/{repo}/referrers/{digest}`, inline index `attestation-manifest` descriptors, and OCI 1.1 Referrers Tag Schema `sha256-<hex>` fallback when the Referrers API returns `404`/`405`/`501`), fetch up to `12` attestation manifests and bounded JSON/DSSE payload blobs (`<= 2097152` bytes streaming cap per blob, zero filesystem layers downloaded), extract normalized CycloneDX/SPDX packages, in-toto `predicateType`s, and `SEC-06`-redacted signer metadata, and return a deterministic locale-invariant diff (`added_packages`, `removed_packages`, `changed_packages`, `added_predicate_types`, `removed_predicate_types`, `signers_base`, `signers_target`, counts, and `warnings`).
- **REQ-032** `[MUST]` (`Unwanted`): IF a caller requests an extra OCI `registry` not present in the opt-in `DOCKERHUB_OCI_EXTRA_REGISTRIES` allowlist (default empty `[]`, max `16` lowercase RFC-1123 public DNS hostnames), OR if a registry returns a `WWW-Authenticate: Bearer` realm pointing to non-HTTPS, non-`:443`, private/reserved IP, or an unallowlisted host (outside `{registryHost, auth.docker.io, ...DOCKERHUB_OCI_EXTRA_AUTH_REALMS}`), OR if an attestation blob exceeds `2097152` bytes or triggers offline/SSRF policies, THEN THE SYSTEM SHALL abort fail-closed with `SSRF_BLOCKED` (exit code `6`) or `OFFLINE_MODE_ACTIVE` without transmitting credentials or leaking secrets, while allowing explicitly allowlisted opt-in OCI v1.1 registries (`GHCR`, `Zot`, `Harbor`) over HTTPS `:443` with DNS pinning on `hub_inspect_oci_manifest`, `hub_compare_tags`, `hub_diff_sbom_attestations`, and CLI `--registry <host>`.
- **REQ-033** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL register `hub_diff_sbom_attestations` in `sre-ro` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`), bringing the catalog to `37` tools (`20/29/36/37` across `sre-ro`/`release-ops`/`admin-ops`/`full`), keep `package.json`, `server.json`, `schemas/dockerhub-endpoints-v2.json`, FINOS CALM, `assets/SKILL.md` (`< 16384` B), and EN/ES docs in exact `1.3.0` parity, and pass Rule Zero certification (`CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, `>= 95%` per-file coverage, `>= 80%` Stryker MSI, `0` HIGH/CRITICAL Trivy/audit, Graphify AST refreshed, `certify_11x_gate` PASS).

---

## 2. Out of Scope (Anti-YAGNI)

1. **Mutations (`push`, `delete`, tag pruning, webhooks, org/PAT management) on non-Docker-Hub registries:** Opt-in multi-registry support is strictly read-only OCI v1.1 manifest/compare/SBOM-diff inspection; Docker Hub Hub-API v2 routes remain locked to `hub.docker.com`.
2. **Cryptographic Fulcio/Rekor online transparency-log signature verification:** Extracts and diffs signer annotations/certificates/builder IDs offline without adding heavy Go/TUF/Sigstore runtime dependencies.
3. **Filesystem layer downloads or container execution:** Never pulls image filesystem layers or touches `/var/run/docker.sock`.
4. **Wildcard or IP-literal entries in `DOCKERHUB_OCI_EXTRA_REGISTRIES`:** Only exact lowercase RFC-1123 public DNS hostnames over HTTPS `:443` are accepted.

---

## 3. Contracts & Behavioral Invariants

- **Default Posture Preserved:** With `DOCKERHUB_OCI_EXTRA_REGISTRIES` unset, the SSRF outbound URL guard rejects every non-Docker-Hub host identically to `v1.2.1`.
- **Blob Cap:** Maximum attestation blob size is `2097152` bytes (`2 MiB`) enforced on both HTTP stream reading and base64-decoded DSSE payloads.
- **Complexity & Coverage:** `CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, `>= 95%` per-file coverage, Stryker `>= 80%` MSI.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-031 | MUST | PASS | `src/services/sbomDiffService.ts:L452` | `tests/unit/v130SbomAndMultiRegistry.test.ts:L666` | OCI 1.1 Referrers + inline + tag fallback + DSSE/CycloneDX/SPDX diff |
| REQ-032 | MUST | PASS | `src/client/ociAuthChallenge.ts:L115` | `tests/unit/v130SbomAndMultiRegistry.test.ts:L601` | Opt-in multi-registry allowlist + SSRF-safe Bearer realm validation |
| REQ-033 | MUST | PASS | `src/mcp/toolsRead.ts:L258` | `tests/unit/schemaDrift.test.ts:L87` | 37 tools (`20/29/36/37`), CLI `tag sbom-diff`, 1.3.0 parity & QA gate |
