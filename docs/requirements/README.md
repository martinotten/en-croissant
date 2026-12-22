# Requirements documentation

Requirements for the En Croissant fork and its native successor **Kingfisher**,
structured according to [req42](https://req42.de) (template revision 2.0.2,
see [about-req42.md](about-req42.md)). The architecture that implements them is
documented with arc42 in [`docs/architecture`](../architecture/README.md).

| #   | Section                                            | Content                                             |
| --- | -------------------------------------------------- | --------------------------------------------------- |
| 1   | [Business Goals](01_business-goals.md)             | Vision and goals BG-1 … in PAM form                 |
| 2   | [Stakeholder](02_stakeholder.md)                   | Roles, topics and influence                         |
| 3   | [Scope](03_scope.md)                               | Business vs product scope, interfaces, out of scope |
| 4   | [Product Backlog](04_product-backlog.md)           | Ranked epics, features and stories with status      |
| 5   | [Supporting Models](05_supporting-models.md)       | Data model, state machines, flows                   |
| 6   | [Quality Requirements](06_quality-requirements.md) | QR-1 … with measurable targets                      |
| 7   | [Constraints](07_constraints.md)                   | Organisational and technical constraints            |
| 8   | [Domain Terminology](08_domain-terminology.md)     | Chess and product vocabulary                        |
| 9   | [Assets](09_assets.md)                             | Budget, time frame, team, external resources        |
| 10  | [Teams](10_teams.md)                               | Work streams and responsibilities                   |
| 11  | [Roadmap](11_roadmap.md)                           | Phases, release path, later topics                  |
| 12  | [Risks & Assumptions](12_risks-assumptions.md)     | RISK-1 … and A-1 …                                  |

The workflow-level evidence (tests per workflow, platform coverage) is kept in
the [parity checklist](../gpui/parity-checklist.md).

The requirements are grouped by req42 sections; Epic 9 keeps its historical
heading `Epic 9: Migration from En Croissant (Tauri)` for stable anchors even
though the Tauri import was removed on 2026-12-21 (ADR-014) and only the
preview→stable profile copy remains. Cross-links use requirement identifiers
(BG-n, Epic/Feature/Story, QR-n, RISK-n, A-n) and architecture identifiers
(ADR-n, R-n, TD-n); `python3 -I /tmp/opencode/check_docs.py .` validates links
and anchors in `docs/architecture` and `docs/requirements`.
