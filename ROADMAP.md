<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Living Roadmap — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

> [!NOTE]
> **Living Roadmap Policy (`ROADMAP-GRADUATE-01`):** Completed 100% milestones — Wave 0 (`v0.1.0-spec`), Wave 1 (`v0.1.0`), Wave 2 (`v0.2.0`), Wave 3 (`v1.0.0` GA), integral real-world hardening (`v1.1.0`), and full convergence hardening (`v1.2.0`) — have been graduated to [CHANGELOG.md](CHANGELOG.md). Only active and upcoming milestones remain below.

## Active & Planned Milestones

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **Milestone 4** | Post-GA Ecosystem — Offline `mcp-dockerhub-lab`, Live Publishing & `docs-11x` Handoff | P1 | 🚧 In Progress | 67% |
| **Milestone 5** | v2 Multi-Registry Research & Extended Governance | P2 | ⏳ Planned | 0% |

## 🚧 Milestone 4: Post-GA Ecosystem — Offline `mcp-dockerhub-lab`, Live Publishing & `docs-11x` Handoff *(In Progress)*
- [x] Stand up dedicated offline sibling repository `mcp-dockerhub-lab` (`QA-LAB-11X-STD`, `6+` trimodal/adversarial scenarios, `--network none`, `--json <= 2 KB`).
- [x] Execute operator-authorized sovereign publishing to `npmjs.org` and Official MCP Registry via `./scripts/publicar-mcp.sh --registry` followed by `./scripts/smoke-npmjs-install.sh 1.2.0`.
- [ ] Drop verified EN/ES documentation handoff proposal into `docs-11x/propuestas/` once `v1.2.0` is live on `npmjs.org` and the Official MCP Registry.

## Milestone 5: v2 Multi-Registry Research & Extended Governance *(Planned)*
- [ ] Evaluate optional OCI Registry v2 adapters (GHCR, Zot, Harbor) behind explicit opt-in host allowlists without relaxing Docker Hub v1 defaults.
- [ ] Evaluate automated SBOM/attestation diffing (`cosign` / `in-toto` referrer predicates) using OCI Referrers API.
