<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Hoja de Ruta Viva — `@sinfallas/mcp-dockerhub-rest`

> 🌐 **Idioma:** [🇺🇸 Read in English](ROADMAP.md) · **Español**

> [!NOTE]
> **Política Living Roadmap (`ROADMAP-GRADUATE-01`):** Los hitos completados al 100% — Ola 0 (`v0.1.0-spec`), Ola 1 (`v0.1.0`), Ola 2 (`v0.2.0`), Ola 3 (`v1.0.0` GA) y la remediación integral de seguridad y pruebas de mundo real (`v1.1.0`) — se graduaron en [CHANGELOG.es.md](CHANGELOG.es.md). Debajo se listan únicamente los hitos activos y futuros.

## Hitos Activos y Planificados

| Hito | Alcance | Prioridad | Estado | Progreso |
| :--- | :--- | :---: | :---: | :---: |
| **Hito 4** | Ecosistema Post-GA — Laboratorio `mcp-dockerhub-lab`, Publicación Live y `docs-11x` | P1 | 🚧 En Progreso | 33% |
| **Hito 5** | Investigación v2 Multi-Registry y Gobernanza Extendida | P2 | ⏳ Planificado | 0% |

## 🚧 Hito 4: Ecosistema Post-GA — Laboratorio `mcp-dockerhub-lab`, Publicación Live y `docs-11x` *(En Progreso)*
- [x] Crear el repositorio hermano dedicado offline `mcp-dockerhub-lab` (`QA-LAB-11X-STD`, `6+` escenarios trimodales/adversariales, `--network none`, `--json <= 2 KB`).
- [ ] Ejecutar publicación soberana autorizada por el operador en `npmjs.org` y Official MCP Registry mediante `./scripts/publicar-mcp.sh --registry` seguida de `./scripts/smoke-npmjs-install.sh 1.1.0`.
- [ ] Entregar propuesta verificada EN/ES en `docs-11x/propuestas/` una vez que `v1.1.0` esté publicado en `npmjs.org` y el Official MCP Registry.

## Hito 5: Investigación v2 Multi-Registry y Gobernanza Extendida *(Planificado)*
- [ ] Evaluar adaptadores OCI Registry v2 opcionales (GHCR, Zot, Harbor) bajo allowlists explícitas sin relajar los valores por defecto de Docker Hub v1.
- [ ] Evaluar comparación automatizada de SBOM/attestations (`cosign` / predicados `in-toto`) usando la API OCI Referrers.
