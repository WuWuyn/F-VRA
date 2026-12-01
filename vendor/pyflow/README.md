# PyFlow source selected for PyShare RQ1/RQ2

This directory has **one active PyFlow source tree**: [`engine/src/pyflow/`](engine/src/pyflow/). It is the pinned fact producer for the [PyShare paper method](../../docs/research/reachability/method/PAPER_METHOD.md). PyShare owns context binding, query proof and reuse. Selecting this source does not accept an RQ1/RQ2 result.

[`SOURCES.json`](SOURCES.json) records every copied file's SHA-256. The source comes from upstream [PyFlow](https://github.com/ZJU-PL/pyflow) base commit `b454f8d88e10251107beebcb3414fca129727710` plus three callgraph changes recorded in that manifest. Its 931 Python-file identity is `67deab0e059fd2fa77e23e935292bc41a409e39289b98d23c070f2be94e1c84e`. The earlier name for this source was P3j. The [paper-era source was archived](../../openspec/changes/select-paper-reachability-method/selection-ledger.json) outside this checkout; its historical runs retain their original source identity.

The engine retains upstream `LICENSE.txt` (Apache-2.0), `pyproject.toml`, `README.md`, and nested source licenses. Upstream Git metadata, environments, generated caches, examples and test suites were not copied.

## Verify the copied source

From the PyShare repository root:

```powershell
& .venv-rq3/Scripts/python.exe -m tools.verify_pyflow_vendor verify
```

This requires no external engine checkout. A successful result verifies source bytes and import root; it does not validate an experiment or runtime environment. To check the local historical archive as well, use `verify-archive`.

## Set up the selected source for a new run

The observed analysis environment used Python 3.11.17 and the package versions in [`requirements.txt`](requirements.txt). To create a separate environment on Windows:

```powershell
uv venv .venv-pyflow --python 3.11.17
uv pip install --python .venv-pyflow/Scripts/python.exe -r vendor/pyflow/requirements.txt
$repoRoot = (Get-Location).Path
$env:PYTHONPATH = "$repoRoot/vendor/pyflow/engine/src;$repoRoot/src;$repoRoot/tools;$repoRoot"
& .venv-pyflow/Scripts/python.exe -c "import pyflow; print(pyflow.__file__)"
```

Record the `SOURCES.json` hash, dependency versions, Python version and source/environment identities in a **new** freeze before an RQ1/RQ2 run. Method behavior changes go in `src/pyshare/engine/`; a necessary engine change needs a new pinned source identity.

Historical freezes and reports under `data/processed/` and `artifacts/` still name the original machine-specific engine paths. They are unchanged historical identities; a repository-local source copy does not retroactively validate those runs. The [method plan](../../docs/research/reachability/method/PYSHARE_METHOD_ARCHITECTURE_DECISION_PLAN.md) states the still-open scientific gates.
