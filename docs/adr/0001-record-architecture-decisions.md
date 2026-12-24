<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# ADR-0001: Record Architecture Decisions

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

`@sinfallas/mcp-dockerhub-rest` is an Enterprise QA-11X standalone sibling of `@sinfallas/mcp-proxmox-rest`, `@sinfallas/mcp-mikrotik-rest`, and `@sinfallas/mcp-nginx-proxy-manager` inside the Ops-11X Sovereign Infrastructure & Tooling Family under `tecno-consultores`.

## Decision

We record significant architectural decisions as numbered Markdown ADRs in `docs/adr/` alongside FINOS CALM 1.2 trust-boundary models (`architecture/mcp-dockerhub-rest.calm.json`) and canonical EARS specifications in `specs/` (`specs/mcp-dockerhub-rest-v1-core.spec.md` and companion specification documents `specs/02..05-*.md`).

## Consequences

Every API surface choice, security boundary (`D1`–`D8` guardrails, Hybrid Safe Mode HMAC planner, `SEC-06`/`SEC-10` redaction), Ops-11X integration contract (`OPS-BACKUP-BEFORE-MUTATE-01`, `OPS-IMG-SYNTHETIC-DIGEST`, SARIF 2.1.0), and release gate remains auditable, traceable to `REQ-NNN` requirements, and mechanically verifiable under QA-11X Rule Zero non-root Docker gates.
