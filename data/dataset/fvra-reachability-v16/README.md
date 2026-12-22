# fvra-reachability-v16: function-level CVE reachability in Python applications

1,270 queries on 358 Python applications and 285 CVEs. Each query asks whether the application has a call
path to a vulnerable function of the release of the package it installs.

Every path behind a `REACHABLE` label was checked by a program: it starts at an entry point, ends at the
vulnerable function, and every call is found on the stated line of the code.

The labels were decided by an LLM agent. A human reviewer, who saw the proposed label and its path, checked 199 queries
from 47 applications taken in alphabetical order: 177 labels were confirmed, 19 were left unsure and 3 were
disputed. The 22 open cases are all labeled `REACHABLE` and keep that label.

| Label | Meaning | Queries |
|---|---|---:|
| `REACHABLE` | At least one call path leads from an entry point to a vulnerable function | 480 |
| `UNREACHABLE_IN_SCOPE` | Every vulnerable function was examined; the code of the environment has no path | 790 |

Step 6 built 1,301 queries. 29 of them could not be asked (no vulnerable function bound to the installed
release, no entry point, or the release does not hold the vulnerable code), and 2 more were dropped after
labelling because every call chain runs through Python 2 files (`OUT_OF_SCOPE_PYTHON2`). The 31 are listed
with their reason in `excluded_queries.csv` and are not part of the benchmark. Analyzers and SCA scanners
were run on the 1,272 queries that could be asked; results count only the 1,270 labelled ones.

A label describes the structure of the code. It does not say whether the flaw can be exploited.

## Getting started

Open `queries.csv`: one query per row, with its label. Every CSV and JSONL file is UTF-8.

```python
import pandas as pd

queries = pd.read_csv("queries.csv", dtype={"repo_id": str})
print(queries.groupby("dependency_type")["label"].value_counts())

# Only paths that stay inside the backward slice of the vulnerable package
inside = queries[(queries["label"] != "REACHABLE") | (queries["path_in_slice"] == True)]
```

Join tables on `query_id` (queries and labels), `repo_id` (repositories, entry points, packages) or
`cve_id` + `package` + `artifact_sha256` (vulnerable functions).

## Columns of `queries.csv`

| Column | Meaning |
|---|---|
| `query_id` | Query identifier |
| `repo`, `repo_id`, `commit_sha` | Application and the commit analysed |
| `cve_id`, `package`, `version` | CVE, vulnerable package and installed release |
| `artifact_sha256` | SHA-256 of the release file on PyPI |
| `label` | Label |
| `dependency_type`, `dependency_depth` | Direct or transitive, and the number of levels (empty when unknown) |
| `severity`, `weakness_group`, `cwes` | Severity and weakness type |
| `vf_count`, `entry_points` | Number of vulnerable functions and of entry points to examine |
| `target_vf` | The vulnerable function the path reaches |
| `path_calls`, `implicit_calls` | Calls on the path, and the steps a framework or callback makes on the application's behalf |
| `path_in_slice` | Whether the path stays within the application, the vulnerable package and the packages that depend on it |
| `vf_mapping` | Whether the vulnerable function is confirmed (`CONFIRMED`), remapped (`REMAPPED`) or uncertain (`UNSURE`) in this release |
| `vf_concern` | The advisory names a function beyond the listed ones |
| `near_miss` | Negative label, but a complete path starts where the policy does not count an entry point |
| `outside_scope_note` | A note about code not in the environment |
| `environment_incomplete` | At least one package of the application failed to install |
| `path_collision_scope` | Two packages of the application write the same file with different content |

The columns from `target_vf` to `path_in_slice` are empty unless the label is `REACHABLE`.

## Fields of `labels.jsonl`

| Field | Meaning |
|---|---|
| `path` | The chain of functions from the entry point to the vulnerable function |
| `edges` | Every call: file, line, `call` or `implicit`, and an explanation. `app/` is application code, `site/` a package |
| `target_vf_id`, `covered_vf_ids` | The vulnerable function reached, or every vulnerable function examined |
| `frontier`, `frontier_complete` | For a negative label: where each branch stops and why |
| `reason` | Why the label holds |
| `if_entry`, `vf_concern`, `outside_scope_note` | Further notes, when present |

## Other files

| File | Content |
|---|---|
| `queries.jsonl` | Location of every vulnerable function: file, line, SHA-256 of the function body |
| `vulnerable_functions.csv` | Vulnerable functions per CVE and release, with `decision` and `note` |
| `cves.csv`, `repositories.csv` | CVEs and applications |
| `entry_points.csv` | Entry points of each application |
| `environment_packages.csv` | Installed packages; `in_slice` marks the backward slice of the application |
| `excluded_queries.csv` | Excluded queries: the step, the reason code, and the label with its reason when one was given |
| `missing_packages.csv` | Packages that could not be installed, and why |
| `statistics.json` | Counts |
| `guidelines/entry-points.md` | The entry-point policy |
| `protocol.json` | Every setting of the capture |
| `SHA256SUMS` | SHA-256 of every file |

## Notes on use

- Queries of the same application are not independent: compute confidence intervals by resampling `repo_id`.
- Labels consider every installed package. 90 of the 480 paths leave the backward slice, so report
  `path_in_slice` separately for a tool that only analyses the slice.
- The release holds neither application sources nor package files. Fetch them again from `commit_sha`,
  `url` and the SHA-256 values. The licence of each application is in `repositories.csv`.
- Some applications may still run a vulnerable release; weigh this before wide publication.

## Licence

The dataset is released under CC BY 4.0. Advisory text and function names come from public advisories
and the analysed open-source projects, under their own terms.
