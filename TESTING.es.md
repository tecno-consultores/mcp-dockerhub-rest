<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Estrategia de Pruebas — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](TESTING.md) · **Español**

Todos los linters, chequeos de tipos, pruebas unitarias/de protocolo, suites de mutación y escaneos de seguridad se ejecutan exclusivamente dentro de contenedores Docker efímeros no-root serializados (Regla Cero QA-11X, `QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `--network none` para suites offline).

## Compuertas Enterprise Planificadas (a partir de Ola 1)

- **Ola 0 (Actual — `DOCS_ONLY`):** Validación FINOS CALM (`validate_calm_architecture`), verificación estructural EARS (`specs/mcp-dockerhub-rest-v1-core.spec.md`, `Status: DRAFT`) y certificación QA-11X Enterprise (`certify_11x_gate`).
- **TypeScript Estricto + ESLint (`make qa-lint`):** `0` advertencias, `CC <= 5`, Cognitiva `<= 5`, `max-params <= 4`, `max-depth <= 3`, `no-explicit-any` y escaneo offline de secretos Trivy.
- **Formato (`make qa-format`):** Verificación Prettier sobre `src/`, `tests/`, configuraciones y workflows.
- **Matriz Unitaria, Seguridad y Protocolo (`make qa-unit`):** Vitest con cobertura `v8` `perFile: true` (`>= 95%` líneas, sentencias, ramas y funciones) usando `InMemoryTransport` real del SDK MCP y `FakeDockerHubServer` local (API Hub v2 + Registry OCI v2).
- **Pruebas de Mutación (`make qa-mutation`):** Stryker Mutator `MSI >= 80%` en módulos de seguridad, guardrails, redactor, Safe Mode y cliente API.
- **Cadena de Suministro y Empaquetado (`make qa-security` / `make qa-pack`):** `pnpm audit --prod --audit-level=high`, Trivy `0` HIGH/CRITICAL, `pnpm pack --dry-run` y prueba smoke de tarball `--prod` aislado.
- **Laboratorio Ground-Truth:** `mcp-dockerhub-lab` dedicado offline (`QA-LAB-11X-STD`, `6+` escenarios trimodales/adversariales, `--network none`, `--json <= 2 KB`).

Consulta el detalle completo en [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md).
