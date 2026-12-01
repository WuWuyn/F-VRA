## ADDED Requirements

### Requirement: Attribute query paths to contextual callsites

The diagnostic SHALL reconcile every focused callsite and all 810 query predictions with the saved context ablation. It SHALL distinguish resolved target alternatives, observed bound transitions, traversable transitions that lead to a frozen VF target, and query paths that survive removal of the investigated transitions. Observations SHALL retain their graph-level scope and existing abstentions.

#### Scenario: Changed binding has an alternative path

- **WHEN** a context-specific transition lies on a route to a frozen target
- **THEN** the diagnostic identifies the site and query and reports whether another recorded route survives without the investigated transitions

#### Scenario: Resolution affects no recorded route

- **WHEN** a finite target is absent from emitted bound transitions or cannot reach a frozen VF
- **THEN** the diagnostic records the distinction without issuing a negative proof
