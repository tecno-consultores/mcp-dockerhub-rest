<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Registro de Cambios

Todos los cambios notables de `@sinfallas/mcp-dockerhub-rest` se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) y [Versionado Semántico](https://semver.org/).

## [Unreleased]

### Añadido
- **Ola 0 — Gobernanza QA-11X Enterprise y Suite Completa de Especificaciones v1:**
  - Configuración QA-11X Enterprise (`.qa-11x.json` v3 con `tier: "enterprise"`, `specsDir: "specs"`, `requireFeatureSpecs: true`, `roadmapPolicy: "living"`), `AGENTS.md`, `LICENSE` (MIT), `.gitignore`, `.github/CODEOWNERS`, `.agents/boundaries.json`, `docs/adr/0001-record-architecture-decisions.md`, modelo FINOS CALM 1.2 (`architecture/mcp-dockerhub-rest.calm.json`) y documentación bilingüe de gobernanza (`README`, `ROADMAP`, `TESTING`, `SECURITY`, `CHANGELOG`).
  - Suite completa de especificaciones v1 en `specs/`: especificación canónica EARS (`specs/mcp-dockerhub-rest-v1-core.spec.md`, `REQ-001`..`REQ-026`, `Status: DRAFT`), catálogo de endpoints Docker Hub API v2 + OCI Registry v2 y 36 herramientas (`specs/02-dockerhub-api-coverage-and-tools.md`), arquitectura modular TypeScript (`specs/03-architecture-and-modules.md`), guardrails `D1`–`D8` y contratos SecOps Ops-11X (`specs/04-security-guardrails-and-ops11x.md`), y pirámide de pruebas QA-11X Enterprise, plan de laboratorio y contrato de publicación en npmjs + Official MCP Registry (`io.github.tecno-consultores/mcp-dockerhub-rest`) (`specs/05-qa-11x-test-pyramid-and-lab.md`).
