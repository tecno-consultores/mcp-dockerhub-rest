<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Hoja de Ruta Viva — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](ROADMAP.md) · **Español**

> [!NOTE]
> **Política Living Roadmap (`ROADMAP-GRADUATE-01`):** Todos los hitos completados al 100% — Ola 0 (`v0.1.0-spec`), Ola 1 (`v0.1.0`), Ola 2 (`v0.2.0`), Ola 3 (`v1.0.0` GA), remediación de mundo real (`v1.1.0`), convergencia integral (`v1.2.0` / `v1.2.1`), Hito 4 (laboratorio offline `mcp-dockerhub-lab`, publicación live en `npmjs.org` + Official MCP Registry y entrega en `docs-11x` / `ops-11x-website`) y **Hito 5 (`v1.3.0` — comparación de SBOM/attestations OCI v1.1 `hub_diff_sbom_attestations` + allowlist multi-registry opt-in `DOCKERHUB_OCI_EXTRA_REGISTRIES`)** — se graduaron en [CHANGELOG.es.md](CHANGELOG.es.md). Debajo se listan únicamente los hitos futuros.

## Hitos Activos y Planificados

| Hito | Alcance | Prioridad | Estado | Progreso |
| :--- | :--- | :---: | :---: | :---: |
| **Hito 6** | Automatización Extendida de Políticas Org/Webhook y Verificación Criptográfica OCI v1.1 | P2 | ⏳ Planificado | 0% |

## Hito 6: Cadena de Suministro y Gobernanza Extendida *(Planificado)*
- [ ] Evaluar verificación offline opcional de transparencia Fulcio/Rekor para bundles Cosign/Sigstore cuando existan verificadores Node.js livianos sin CGO.
- [ ] Dar seguimiento a nuevas capacidades de webhooks de cumplimiento e inmutabilidad en la API v2 de Docker Hub.
