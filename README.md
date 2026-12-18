# F-VRA: function-level vulnerability reachability for Python applications

This repository holds the code, the data and the report of one study. It builds a benchmark of
Python applications that pin a vulnerable release of a PyPI package, labels for each (application,
CVE, vulnerable function) whether an entry point of the application can call the vulnerable
function, and compares the F-VRA linker with call-graph tools (PyCG, PyFlow, JARVIS), package
summaries and SCA scanners on it. It also measures how well a CVE can be mapped to its vulnerable
functions.

| Research question | Data | Code | Results |
|---|---|---|---|
| RQ1, RQ2: reachability and its cost | `data/evaluation` | `src/pyshare/fvra`, `evaluation/` | `report/results` |
| RQ3: CVE to vulnerable function | `data/rq3` | `src/pyshare/evaluation/vf_*`, `src/pyshare/localization` | `report/data/localization_stats.json` |
| Benchmark | `data/benchmark`, `data/dataset` | `benchmark/` | `data/dataset/pyshare-reachability-v16` |

Start with [docs/REPRODUCE.md](docs/REPRODUCE.md): the layout, the environments, and the commands that
rebuild every table and figure, every analysis, and the benchmark itself.
[docs/ARCHIVE.md](docs/ARCHIVE.md) lists what earlier versions held and where they are kept.

```powershell
uv sync --frozen --all-extras --python 3.12
.venv\Scripts\python.exe -m pytest
.venv\Scripts\python.exe tools\check_golden.py rerun
```

Vulnerable functions and path labels were assigned by an agent following the instructions in
`benchmark/vf_review/AGENT.md` and `benchmark/path_review/AGENT.md`; no person reviewed each label.

## Library modules

- [Package analysis](docs/modules/package-analysis.md): call graph of a package, its `S_i` and `S_o` summaries.
- [Project analysis](docs/modules/project-analysis.md): entry points and external API use of an application.
- [Reachability](docs/modules/reachability.md): composing application usage and package summaries into paths.
