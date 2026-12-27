<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Estrategia de Pruebas y Evidencia Verificada v1.1.0 — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](TESTING.md) · **Español**

Todos los linters, chequeos de tipos, pruebas unitarias/de protocolo/de integración, suites de mutación, escaneos de seguridad y pruebas de empaquetado en sala limpia se ejecutan exclusivamente dentro de contenedores Docker efímeros no-root serializados (Regla Cero QA-11X, `QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `--network none` para suites offline).

## Compuertas Enterprise v1.1.0 Verificadas

| Compuerta | Comando (`scripts/qa.sh` / `Makefile`) | Umbral | Resultado Verificado v1.1.0 |
| :--- | :--- | :--- | :--- |
| **TypeScript + ESLint + Secretos** | `./scripts/qa.sh lint` (`make qa-lint`) | `0` errores TS, `0` advertencias ESLint (`CC <= 5`, Cognitiva `<= 5`, `max-params <= 4`, `max-depth <= 3`), `0` secretos Trivy | **PASS** (`0` errores, `0` advertencias, `0` secretos) |
| **Formato Prettier** | `./scripts/qa.sh format` (`make qa-format`) | 100% formateado (incl. `architecture/*.json`, `schemas/*.json`) | **PASS** |
| **Suite Unitaria, Protocolo e Integración Real** | `./scripts/qa.sh unit` (`make qa-unit`) | Vitest `v8` `perFile: true >= 95%` en los 44 archivos de `src/` (incl. `src/index.ts`) | **PASS** (`17` archivos de test, `57/57` pruebas; **99.63% líneas / 97.26% ramas / 99.71% funciones**, `>= 95%` en cada archivo) |
| **Pruebas de Mutación (Stryker)** | `./scripts/qa.sh mutation` (`make qa-mutation`) | `MSI >= 80%` en 21 módulos críticos de seguridad/cliente/HTTP/sobre/servicios | **PASS** (**81.67% MSI**; `2172` eliminados + `25` timeout / `2690` mutantes, `0` errores) |
| **Seguridad Supply Chain e IaC** | `./scripts/qa.sh security` (`make qa-security`) | `0` HIGH/CRITICAL (`pnpm audit --prod` + Trivy secret/misconfig/vuln + chequeos `0600`) | **PASS** (`0` HIGH/CRITICAL) |
| **Empaquetado, Paridad y Smoke Limpio** | `./scripts/qa.sh pack`, `./scripts/publicar-mcp.sh --dry-run --registry`, `./scripts/smoke-npmjs-install.sh` | Lista estricta de tarball, ejecución por symlink, `mcp-publisher validate`, stdio `19`/`36` tools + HTTP `/healthz`/`/mcp`/`/metrics`, `0` fugas | **PASS** (`server.json` válido con `mcp-publisher v1.8.16`; smoke offline symlink + stdio + HTTP superado) |
| **Arquitectura y Conformidad EARS** | `validate_calm_architecture` + `certify_11x_gate` | FINOS CALM 1.2 válido + `REQ-001`..`REQ-030` todos `PASS` | **PASS** (`7` nodos, `6` relaciones, `7` controles; `30/30` EARS PASS) |

## Suites de Prueba (17 Archivos, 57 Pruebas)

- **Núcleo Unitario y Seguridad (`tests/unit/securityFoundation.test.ts`, `configInventory.test.ts`, `clientHubOci.test.ts`, `coverageEdges.test.ts`):** `fileGuard` `0600`, anti-symlink, confinamiento `DOCKERHUB_DATA_DIR`, validadores/anti-ReDoS, redactor fail-closed `SEC-06`/`SEC-10`, *DNS pinning* con `undici.Agent` y rangos IPv4/IPv6 privados/CIDR, modo air-gap offline, autenticación JWT single-flight, rastreador de cuotas, *circuit breaker*, bloqueo local `RETIRED_ENDPOINT_FORBIDDEN` y `FakeDockerHubServer` local (Hub API v2 + OCI Registry v2).
- **Guardrails, Safe Mode, SecOps y Endurecimiento de Mutación (`tests/unit/guardrailsAndSafeMode.test.ts`, `secOpsAndCompliance.test.ts`, `wave2EdgeBranches.test.ts`, `mutationHardening.test.ts`, `mutationHardeningV11.test.ts`):** `D1`–`D8` (incl. bloqueo fail-closed D2/D3 por tag individual y `D7` no anulable), Hybrid Safe Mode HMAC-SHA256 (`TTL <= 300s`, `timingSafeEqual`, diario anti-replay `0600` cross-process `SafePlanJournal`), poda gobernada (`max_delete <= 100`), `HUB-SEC-001..016` (cero `PASS` hardcodeados, *drift* real verificado vía `baseline_file` SHA-256/Ed25519), verificador Ops-11X digest/N-1 y SARIF 2.1.0 `0600` + `.sha256` con basename portable.
- **Invariantes Tri-Modales y Barrel Público (`tests/unit/trimodalInvariants.test.ts`, `tests/fixtures/trimodalFixtures.ts`):** Transiciones de estado QA-11X L13 Virgen/Nominal/Degradado, validación del barrel `src/index.ts` y verificación de cero `devDependencies` importadas en `dist/`.
- **Contrato Real del SDK MCP (`tests/protocol/mcpSdkContract.test.ts`):** Verifica las 36 herramientas en 4 perfiles (`19/28/35/36`), 4 recursos `dockerhub://` y 4 prompts `sop_*` sanitizados (`SEC-17`) sobre `InMemoryTransport` + `Client` reales de `@modelcontextprotocol/sdk`.
- **HTTP Streamable, CLI y Paridad de Manifiestos (`tests/unit/httpStreamable.test.ts`, `cliCommands.test.ts`, `schemaDrift.test.ts`):** Auth Bearer/RBAC/JWT (`nbf`) fail-closed, allowlists Host + CIDR IPv4/IPv6, 6 cabeceras OWASP OSHP, rechazo `400` a JSON-RPC batch, `415`/`413`/`429`, `/healthz`, `/metrics` Prometheus sobre bundles persistentes, 13 subcomandos CLI (incl. `plan execute`), `QA-CLI-TTY-01`, `--quiet-ok <= 512 B` y paridad `package.json`/`server.json`/CALM/`schemas/dockerhub-endpoints-v2.json`/`dist/cli.js --version`.
- **Integración Real de Subprocesos, Red e Infra (`tests/integration/cliSubprocessReal.test.ts`, `networkRealWorld.test.ts`, `scriptsAndInfra.test.ts`):** Ejecuta `dist/cli.js` mediante symlinks reales (`serve --transport=http` + `SIGTERM`, pipe stdio no-TTY, flujo cross-process `prune -> plan execute -> anti-replay`, `sha256sum -c` sobre SARIF movido), abortos por timeout TCP real, redirección `307` cross-origin entre 2 servidores eliminando `Authorization`, corte de stream `Transfer-Encoding: chunked`, protección anti-*DNS rebinding* con `undici.Agent` y validación en sandbox de scripts/compose/Makefile/CI.

Consulta el detalle completo en [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md).
