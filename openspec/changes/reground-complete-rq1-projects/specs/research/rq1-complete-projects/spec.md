## ADDED Requirements

### Requirement: Evaluate the complete-build project subset

The evaluation SHALL select projects from recorded application-root and demanded-package build states independently of labels and predictions. It SHALL account for each canonical record and independently verify installed-source identities for the included VF alternatives.

#### Scenario: An included project has a target or path gap

- **WHEN** a project has converged graph inputs but a VF anchor, contextual witness, or negative closure is missing
- **THEN** the evaluation retains the record with its evidence disposition and does not infer a negative verdict from an absent path

#### Scenario: The scope is reviewed against the prior result

- **WHEN** the evaluation publishes metrics
- **THEN** it compares predictions on the same included query IDs, identifies excluded projects, and separates graph metrics from proof coverage
