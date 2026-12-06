# Reachability
This module composes:

- the project Usage Index
- package `S_i` and `S_o` summaries
- known vulnerable-function names

It performs path-aware breadth-first search and returns concrete paths that
reach a vulnerable function.

## Python API

```python
from pyshare.core.models import ExternalNode, LibrarySummary
from pyshare.reachability.engine import ReachabilityQueryEngine

usage_index = [
    ExternalNode(
        file_path="<external:sample>",
        function_name="sample.public_api",
        qualified_name="sample.public_api",
        target_module="sample",
        target_name="public_api",
    )
]

summaries = {
    "sample": LibrarySummary(
        inner_summary={
            "sample.public_api": {"sample.Client.fetch"},
        },
        outer_summary={
            "sample.public_api": {"requests.get"},
        },
    )
}

report = ReachabilityQueryEngine(
    usage_index,
    summaries,
    vulnerabilities={"requests.get"},
).check_reachability()

print(report.is_vulnerable)
for path in report.paths:
    print(" -> ".join(path.tpl_chain))
```

The engine checks direct vulnerable calls before summary expansion, then
follows `S_o` across package boundaries. Vulnerabilities can match either
internal `S_i` functions or external `S_o` targets.

## CLI

Run reachability against a project and local dependency source:

```powershell
pyshare scan --cve CVE-EXAMPLE --project ./app --vf sample.Client.fetch --package-source sample=./packages/sample --explain --format json
```

Repeat `--vf` for multiple known targets, or supply a JSON list or JSONL file
with `--vf-file`. The CVE ID labels the report. A scan with no target names
returns `unknown`.

Repeat `--package-source ROOT=PATH` for local package directories or `.py` files.
Use `--package-report ROOT=PATH` when the call graph JSON already exists. `ROOT`
is the top-level import name. The scanner uses the supplied sources and reports
to follow calls across package boundaries.

With `--explain`, the JSON output includes `call_chain`. `--output` writes the
JSON to a file, and multiple projects from `--portfolio` produce a JSON array.
`--fail-on-affected` exits with code 1 when any result is `reachable`.

## Test

```powershell
pytest tests/unit/test_reachability.py tests/unit/test_analysis.py
```

Tests cover direct calls, summary-based cross-library expansion, and CLI scans.
