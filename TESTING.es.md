<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Estrategia de Pruebas y Evidencia Verificada v1.0.0 — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](TESTING.md) · **Español**

Todos los linters, chequeos de tipos, pruebas unitarias/de protocolo, suites de mutación, escaneos de seguridad y pruebas de empaquetado se ejecutan exclusivamente dentro de contenedores Docker efímeros no-root serializados (Regla Cero QA-11X, `QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `--network none` para suites offline).

## Compuertas Enterprise v1.0.0 Verificadas

| Compuerta | Comando (`scripts/qa.sh` / `Makefile`) | Umbral | Resultado Verificado v1.0.0 |
| :--- | :--- | :--- | :--- |
| **TypeScript + ESLint + Secretos** | `./scripts/qa.sh lint` (`make qa-lint`) | `0` errores TS, `0` advertencias ESLint (`CC <= 5`, Cognitiva `<= 5`, `max-params <= 4`, `max-depth <= 3`), `0` secretos Trivy | **PASS** (`0` errores, `0` advertencias, `0` secretos) |
| **Formato Prettier** | `./scripts/qa.sh format` (`make qa-format`) | 100% formateado | **PASS** |
| **Suite Unitaria, Seguridad y Protocolo SDK** | `./scripts/qa.sh unit` (`make qa-unit`) | Vitest `v8` `perFile: true >= 95%` (líneas, sentencias, ramas, funciones) | **PASS** (`11` archivos de test, `34/34` pruebas; **99.91% líneas / 97.79% ramas / 99.81% funciones**, `>= 95%` en cada archivo) |
| **Pruebas de Mutación (Stryker)** | `./scripts/qa.sh mutation` (`make qa-mutation`) | `MSI >= 80%` en 13 módulos críticos de seguridad/cliente/HTTP/sobre | **PASS** (**84.14% MSI**; `1230` eliminados + `27` timeout / `1494` mutantes, `0` errores) |
| **Seguridad Supply Chain e IaC** | `./scripts/qa.sh security` (`make qa-security`) | `0` HIGH/CRITICAL (`pnpm audit --prod` + Trivy secret/misconfig/vuln) | **PASS** (`0` HIGH/CRITICAL) |
| **Empaquetado, Paridad y Smoke Limpio** | `./scripts/qa.sh pack`, `./scripts/publicar-mcp.sh --dry-run --registry`, `./scripts/smoke-npmjs-install.sh` | Lista estricta de tarball, `mcp-publisher validate`, stdio `19`/`36` tools, `0` fugas | **PASS** (`server.json` válido con `mcp-publisher v1.8.16`; smoke offline de tarball superado) |
| **Arquitectura y Conformidad EARS** | `validate_calm_architecture` + `certify_11x_gate` | FINOS CALM 1.2 válido + `REQ-001`..`REQ-026` todos `PASS` | **PASS** (`6` nodos, `5` relaciones, `3` controles; `26/26` EARS PASS) |

## Suites de Prueba

- **Núcleo Unitario y Seguridad (`tests/unit/securityFoundation.test.ts`, `configInventory.test.ts`, `clientHubOci.test.ts`):** `fileGuard` `0600`, anti-symlink, validadores/anti-ReDoS, redactor fail-closed `SEC-06`/`SEC-10`, guardia DNS anti-SSRF, modo air-gap offline, autenticación JWT single-flight, rastreador de cuotas, *circuit breaker*, bloqueo local `RETIRED_ENDPOINT_FORBIDDEN` y `FakeDockerHubServer` local (Hub API v2 + OCI Registry v2).
- **Guardrails, Safe Mode y SecOps (`tests/unit/guardrailsAndSafeMode.test.ts`, `secOpsAndCompliance.test.ts`, `wave2EdgeBranches.test.ts`, `mutationHardening.test.ts`):** `D1`–`D8` (incl. `D7` no anulable), Hybrid Safe Mode HMAC-SHA256 (`TTL <= 300s`, `timingSafeEqual`, anti-replay), poda gobernada (`max_delete <= 100`), `HUB-SEC-001..016`, verificador Ops-11X digest/N-1, instantáneas de *drift* y SARIF 2.1.0 `0600` + `.sha256`.
- **Contrato Real del SDK MCP (`tests/protocol/mcpSdkContract.test.ts`):** Verifica las 36 herramientas en 4 perfiles (`19/28/35/36`), 4 recursos `dockerhub://` y 4 prompts `sop_*` sanitizados (`SEC-17`) sobre `InMemoryTransport` + `Client` reales de `@modelcontextprotocol/sdk`.
- **HTTP Streamable, CLI y Paridad de Manifiestos (`tests/unit/httpStreamable.test.ts`, `cliCommands.test.ts`, `schemaDrift.test.ts`):** Auth Bearer/RBAC/JWT fail-closed, allowlists Host/CIDR, 6 cabeceras OWASP OSHP, `415`/`413`/`429`, `/healthz`, `/metrics` Prometheus, 12 subcomandos CLI, `QA-CLI-TTY-01`, `--quiet-ok <= 512 B` y paridad `package.json`/`server.json`/CALM/`dist/cli.js --version`.

Consulta el detalle completo en [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md).
