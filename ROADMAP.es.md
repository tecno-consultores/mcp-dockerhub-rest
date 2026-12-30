<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Hoja de Ruta Viva — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](ROADMAP.md) · **Español**

> [!NOTE]
> **Política Living Roadmap (`ROADMAP-GRADUATE-01`):** Los hitos completados al 100% — Ola 0 (`v0.1.0-spec`), Ola 1 (`v0.1.0`), Ola 2 (`v0.2.0`), Ola 3 (`v1.0.0` GA), remediación de mundo real (`v1.1.0`), convergencia integral (`v1.2.0`) y el Hito 4 (laboratorio offline `mcp-dockerhub-lab`, publicación live en `npmjs.org` + Official MCP Registry y entrega en `docs-11x` / `ops-11x-website`) — se graduaron en [CHANGELOG.es.md](CHANGELOG.es.md). Debajo se listan únicamente los hitos futuros.

## Hitos Activos y Planificados

| Hito | Alcance | Prioridad | Estado | Progreso |
| :--- | :--- | :---: | :---: | :---: |
| **Hito 5** | Investigación v2 Multi-Registry y Gobernanza Extendida | P2 | ⏳ Planificado | 0% |

## Hito 5: Investigación v2 Multi-Registry y Gobernanza Extendida *(Planificado)*
- [ ] Evaluar adaptadores OCI Registry v2 opcionales (GHCR, Zot, Harbor) bajo allowlists explícitas sin relajar los valores por defecto de Docker Hub v1.
- [ ] Evaluar comparación automatizada de SBOM/attestations (`cosign` / predicados `in-toto`) usando la API OCI Referrers.
