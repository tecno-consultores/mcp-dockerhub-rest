<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

All notable changes to `@sinfallas/mcp-dockerhub-rest` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Wave 0 — QA-11X Enterprise Governance & Complete v1 Specification Suite:**
  - Established Enterprise QA-11X configuration (`.qa-11x.json` v3 with `tier: "enterprise"`, `specsDir: "specs"`, `requireFeatureSpecs: true`, `roadmapPolicy: "living"`), `AGENTS.md`, `LICENSE` (MIT), `.gitignore`, `.github/CODEOWNERS`, `.agents/boundaries.json`, `docs/adr/0001-record-architecture-decisions.md`, FINOS CALM 1.2 model (`architecture/mcp-dockerhub-rest.calm.json`), and bilingual governance documentation (`README`, `ROADMAP`, `TESTING`, `SECURITY`, `CHANGELOG`).
  - Authored complete v1 specification suite in `specs/`: canonical EARS spec (`specs/mcp-dockerhub-rest-v1-core.spec.md`, `REQ-001`..`REQ-026`, `Status: DRAFT`), Docker Hub API v2 + OCI Registry v2 endpoint & 36-tool catalog (`specs/02-dockerhub-api-coverage-and-tools.md`), modular TypeScript architecture (`specs/03-architecture-and-modules.md`), `D1`–`D8` guardrails & Ops-11X SecOps contracts (`specs/04-security-guardrails-and-ops11x.md`), and QA-11X Enterprise test pyramid, lab plan & npmjs / Official MCP Registry (`io.github.tecno-consultores/mcp-dockerhub-rest`) publishing contract (`specs/05-qa-11x-test-pyramid-and-lab.md`).
