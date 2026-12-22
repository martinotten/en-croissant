# Architecture documentation

Architecture documentation for the En Croissant fork and its native successor
**Kingfisher**, structured according to [arc42](https://arc42.org) (template
version 9.1.3, see [about-arc42.md](about-arc42.md)). It describes the target
architecture — the native GPUI app in `apps/ec-gpui` and the UI-framework-free
crates in `crates/`. The React/Tauri app was removed from this repository
([ADR-016](09_architecture_decisions.md#adr-016-remove-the-reacttauri-app-before-the-release-gates-pass));
where sections still mention it, they mean the upstream app.

The requirements behind it are documented with req42 in
[`docs/requirements`](../requirements/README.md). Detailed migration and release
material stays in [`docs/gpui`](../gpui/README.md).

| #   | Section                                                    | Content                                                             |
| --- | ---------------------------------------------------------- | ------------------------------------------------------------------- |
| 1   | [Introduction and Goals](01_introduction_and_goals.md)     | Requirements overview, top quality goals, stakeholders              |
| 2   | [Architecture Constraints](02_architecture_constraints.md) | Technical, organisational and convention constraints                |
| 3   | [Context and Scope](03_context_and_scope.md)               | Business and technical context, external partners                   |
| 4   | [Solution Strategy](04_solution_strategy.md)               | Key technology and decomposition decisions per quality goal         |
| 5   | [Building Block View](05_building_block_view.md)           | GPUI app and shared crates, levels 1–3                              |
| 6   | [Runtime View](06_runtime_view.md)                         | Startup, analysis, saving, HTTP, databases, play, sign-in, shutdown |
| 7   | [Deployment View](07_deployment_view.md)                   | Release matrix, installed layout, profiles, channels                |
| 8   | [Cross-cutting Concepts](08_concepts.md)                   | Threading, persistence, security, i18n, accessibility, testing      |
| 9   | [Architecture Decisions](09_architecture_decisions.md)     | ADR-001 … ADR-016                                                   |
| 10  | [Quality Requirements](10_quality_requirements.md)         | Quality tree and measurable scenarios                               |
| 11  | [Risks and Technical Debts](11_technical_risks.md)         | Risks, debts and mitigations                                        |
| 12  | [Glossary](12_glossary.md)                                 | Technical terms                                                     |

Diagrams are Mermaid blocks and render on GitHub and in most Markdown viewers.
