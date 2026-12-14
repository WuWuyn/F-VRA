# Reproducible CVE reachability benchmark

This folder implements the CVE-to-VF protocol from frozen public sources through independently labeled structural reachability queries. Run the modules from the repository root with PyShare installed. Install the `reachability` extra for the bounded workers. PyCG is an optional installation and PyFlow loads from the vendored source.

```powershell
python -m pip install -e ".[dev,reachability]"
python -m pip install -e vendor/pyflow/engine "pycg==0.0.8"
```

The second command prepares both comparison backends. PyShare alone uses the first command.

Use one workspace per capture under `artifacts/pipeline_runs/` or another storage directory. The first command saves `protocol.json`. Every stage writes its output and a hash-linked manifest.

`protocol.json` holds every setting that shapes the frame: the cutoff, the seed, the `discovery` block for GitHub Search and screening, and the analyzer bounds. The `rationale` entry gives the basis for each value and marks the provisional ones. With `require_clean_source: true`, a live request stops when `src/`, this folder or `pyproject.toml` has uncommitted changes. Each new receipt references `runner/source-<id>.json` with the pipeline commit. A pilot protocol can set the flag to false, and the record then keeps the changed paths and the tracked diff. Acquisition stages accept `--fetch` for missing responses. Omit it when replaying a frozen workspace. Keep the workspace on a filesystem that supports same-directory hard links for atomic publication.

## Current state (2026-12-10)

To continue on another machine or in a new session, start with [HANDOFF.md](HANDOFF.md): goals, decisions with their dates, how to restore the v8 workspace from its zip, next steps and working conventions.

The current capture is `artifacts/pipeline_runs/reachability-v8`, run through Step 3c under the protocol in this folder (commit `a9b52014`). Its funnel, labels, sharing statistics and limitations are in [RUN_REPORT_reachability-v8.md](RUN_REPORT_reachability-v8.md), and the stage reports, manifests, repository order and passing pairs are copied, under version control, to [results/reachability-v8/](results/reachability-v8/README.md). Reports for earlier workspaces (v3, v4, v5, v7) are kept for the record of decisions only.

| Step | Module | v8 output |
|---|---|---|
| 1. CVE and PyPI snapshot | `collection --step 1` | 1,605 (CVE, distribution) pairs with reviewed affected ranges |
| 2. Freeze the CVE set | `step02_cve_sample` | 1,503 CVEs, 366 distributions |
| 3a. Code search | `step03a_search` | 62,852 repositories (first page per query; 997 of 2,525 queries truncated) |
| 3b. Metadata screen | `step03b_repos` | 3,546 repositories |
| 3b. SBOM screen | `step03b_sbom` | 357 pass, 1,266 without an SBOM go on to Step 3c |
| 3c. Confirm at the cutoff | `step03c_lockfiles` | 466 repositories, 1,899 (CVE, repository) pairs, 345 CVEs, 111 distributions |
| 4. Capture sources and freeze the cohort | `step04_screen`, `step04_library` | Not run. Library classification added on 2026-12-10. Rewritten on 2026-12-10 to read the Step 3c order and pairs; runs in a new workspace `reachability-v9` because its protocol settings changed |

The capture replays offline from copied `raw/` evidence. With the GitHub token in the environment (see below), the v8 commands are:

```powershell
uv run --no-project --with-editable . python -m experiments.reachability_pipeline.collection --step 1 --work artifacts/pipeline_runs/reachability-v8 --protocol experiments/reachability_pipeline/protocol.json --offline
uv run --no-project --with-editable . python -m experiments.reachability_pipeline.step02_cve_sample --work artifacts/pipeline_runs/reachability-v8
uv run --no-project --with-editable . python -m experiments.reachability_pipeline.step03a_search --work artifacts/pipeline_runs/reachability-v8
uv run --no-project --with-editable . python -m experiments.reachability_pipeline.step03b_repos --work artifacts/pipeline_runs/reachability-v8 --workers 4
uv run --no-project --with-editable . python -m experiments.reachability_pipeline.step03b_sbom --work artifacts/pipeline_runs/reachability-v8
uv run --no-project --with-editable . --env-file .env python -m experiments.reachability_pipeline.step03c_lockfiles --work artifacts/pipeline_runs/reachability-v8 --fetch --workers 4
```

Add `--fetch` to a step to capture responses that are missing from `raw/`. A live capture needs a clean source tree (`require_clean_source`) and the GitHub token: pass `--env-file .env` to `uv run`, as the commands with `--fetch` or `--run` here do. Without the token GitHub answers 403 and the step stops at once with that message; rate-limit and connection waits are printed on stderr.

Next, agreed on 2026-12-10: Step 4 is changed to read `lockfiles/selection.jsonl` and `lockfiles/pairs.jsonl` and to reuse `head_before_cutoff`; it then captures the source archive, finds the web entry point and installs the locked environment. It runs first on the top 10 repositories of the greedy order, to find faults and measure disk and time per repository, and then on all 466 in that order. The first 90 already cover all 345 CVEs, so an interrupted run still serves RQ1 to RQ3; the rest, ordered to raise release sharing first, serve reuse and sharing (RQ4).

## Freeze the CVE set

Freeze the CVE set from the frozen Step 1 snapshot before any downstream search. The unit is a `(CVE, distribution)` pair, and every eligible pair is kept: there is no sampling.

```powershell
python -m experiments.reachability_pipeline.step02_cve_sample --work $work --fetch
```

A pair is `ELIGIBLE` when the CVE was published before the cutoff, it has a supported reviewed PyPI claim, at least one hashed affected file, and a VF candidate with an upstream reference. Other pairs keep their reason in `cve_sample/frame.jsonl`.

Each eligible pair gets a weakness group, for reporting only. Its CWE IDs are the union of `database_specific.cwe_ids` over the reviewed advisories that support the pair. Each CWE maps to the first group in `cve_sample.groups` whose `cwe_anchors` entry is the CWE or one of its `ChildOf` ancestors in view `cwe_catalog.view` (CWE-1000) of the pinned MITRE catalog. Pairs outside every anchor go to `fallback_group`, and pairs without a CWE go to `unclassified_group`. The catalog ZIP is kept with its receipt under `raw/cwe/`, and the loader checks its version. `cve_sample/weakness.jsonl` records each pair's CWEs, matched anchor, CWE-1000 pillars and the IDs the catalog cannot place (deprecated or category IDs).

The PyPI Trove classifiers of each distribution's newest affected release give a package type by the rules in `cve_sample.package_types`. It is recorded in `cve_sample/package_types.jsonl` and cross-tabulated per weakness group. The metadata responses are kept with receipts under `raw/pypi-json/`.

Each pair also gets a severity: the highest GitHub-reviewed `database_specific.severity` (LOW, MODERATE, HIGH, CRITICAL) among its supporting advisories, or `UNRATED`. Weakness group, severity and package type select nothing; they split results. `cve_sample/sample.jsonl` holds every eligible pair with its labels and `seed_groups`, the CVE-to-VF seed records behind it. `cve_sample/report.json` counts pairs, CVEs, distributions, severities and package types overall and per weakness group, the CWE-1000 pillars, and the distributions with the most CVEs, so results can be reported per CVE and per distribution.

The protocol in an existing workspace cannot change. To reuse a snapshot captured under an earlier protocol, copy its `raw/` directory into a new workspace and replay Step 1 offline with the current protocol.

## Find repositories that use the affected packages (superseded by Steps 3a to 3c)

`step03_discovery` downloads every dependency file it finds. Steps 3a, 3b and 3c below replace it with a metadata screen first and a read at the cutoff commit; the module is kept because the old Step 4 still reads its output.

```powershell
python -m experiments.reachability_pipeline.step03_discovery --work $work --fetch
```

Step 3 runs on every distribution of the frozen CVE set. For each entry of `code_search.files` it sends `"<name>" <query>` to GitHub code search, once per spelling (the canonical name and, for names with `-`, the `_` spelling), for `code_search.pages` pages. GitHub's `filename:` qualifier matches substrings, so each query carries an extension qualifier and `name_pattern` keeps exact dependency filenames only. Results are GitHub best-match order; `queries.jsonl` flags a query as `truncated` when `total_count` exceeds the pages read.

Inside the returned results, files are ordered by `rank(seed, "discovery", "<distribution>|<repo_id>|<path>")`. Forks and the distribution's own upstream repository are skipped. Every remaining hit on the page is fetched by blob SHA and parsed (`fetch_per_query` equals `per_page`, 100). A blob is downloaded once per (repository ID, blob SHA), so a lockfile found under several distributions, or at two paths with equal content, is fetched once and parsed for each distribution. Searches run one at a time at `search_interval_seconds`; blob downloads run in background threads paced under the core API limit (`--blob-interval`, default 0.75 s between requests across all threads), and parsing follows the fixed order, so threads and pacing never change the output. `files.jsonl` records each file as `DECLARED`, `NOT_DECLARED`, `PARSE_ERROR`, `FORK`, `UPSTREAM_REPOSITORY`, `NOT_FETCHED` or `BLOB_UNAVAILABLE`. For each declaring file and each CVE of the distribution in the frozen set, `matches.jsonl` gives `LOCK_MATCH` (an exact pin on an affected version), `CONSTRAINT_MATCH` (a range that admits an affected version) or `NO_MATCH`. `candidates.jsonl` keeps the strongest level per (CVE, repository).

`report.json` counts candidates per CVE with its weakness group and severity, and the lock-matched (CVE, repository) pairs and repositories. Searches run per distribution, so every CVE of a distribution is matched against the same files. It also gives a first share measure from parsed pins: how many pinned `name==version` entries appear in at least 2, 5 and 10 projects. Code search reflects the index at capture time; Step 4 pins each repository to a revision before the cutoff and re-reads its manifest there.


## Search first, then screen repositories by metadata (Steps 3a and 3b)

Reading every dependency file Step 3 finds costs about 67,000 blob downloads for 56,000 repositories (measured on 2,201 of the search pages), most of them in repositories that later screens drop. Steps 3a and 3b replace the download part of Step 3 with a cheap screen first.

```powershell
python -m experiments.reachability_pipeline.step03a_search --work $work --fetch
python -m experiments.reachability_pipeline.step03b_repos --work $work --fetch
python -m experiments.reachability_pipeline.step03b_sbom --work $work --fetch
```

Step 3a sends the same searches as Step 3 (same request parameters, so captured pages under `raw/github/code-search/` are reused) and downloads nothing. `search/hits.jsonl` keeps each hit whose file name fully matches the kind's `name_pattern`, with the repository ID, GraphQL node ID, fork flag, whether it is the distribution's own upstream, path and blob SHA. `search/queries.jsonl` records every search with GitHub's `total_count` and a `truncated` flag.

Step 3b screens every non-fork, non-upstream repository of Step 3a through GitHub GraphQL, in sorted node-ID order and two passes. The light pass (`repo_screen.light_batch_size`, 100 IDs per request) reads flags, creation date, disk usage, stars, languages with their byte sizes, description and topics. The history pass (`repo_screen.history_batch_size`, 25 IDs per request, because the commit counts time out on larger requests) runs only for repositories that pass every light rule, and reads the last default-branch commit before the cutoff, the commits before the cutoff and the commits in `[cutoff - repo_screen.activity_window_days, cutoff)` (365 days; Step 4 keeps `screen.activity_window_days`). A request the server times out is split in half until it succeeds or holds one repository; every attempt is kept with its request body and receipt under `raw/github/graphql/light/` and `raw/github/graphql/history/`. Batches run in `--workers` threads and are assembled in batch order.

Each repository in `repos/repositories.jsonl` keeps every rule it fails and, as `status`, the first one in this order: `NO_METADATA`, `NO_DESCRIPTION`, `NOT_SOURCE_REPOSITORY` (private, fork, mirror or template), `ARCHIVED`, `CREATED_AFTER_CUTOFF`, `NO_WEB_TERM` (no `web_terms` entry in the description or topics), `NONAPP_TERM`, `PYTHON_TOO_SMALL`, `PYTHON_TOO_LARGE`, `PYTHON_SHARE_LOW`, `REPO_TOO_LARGE`, then from the history pass `NO_COMMIT_BEFORE_CUTOFF`, `TOO_FEW_COMMITS` and `INACTIVE`; otherwise `PASS`. Terms match whole words, case ignored, with `-`, `_` and space equivalent and no stemming. The thresholds and their sources are in `repo_screen` and its rationale. `repos/report.json` gives the cumulative funnel in rule order, how many repositories fail each rule alone, and quantiles of size, activity and stars. Flags, languages, size, description and topics are GitHub's current values; commit history is read as of the cutoff from the current default branch, filtered by commit date, which a committer can set freely.

The SBOM step captures, for every repository that passes Step 3b, the SPDX SBOM of GitHub's dependency graph (`GET /repos/{owner}/{repo}/dependency-graph/sbom`, one request per repository at `sbom.request_interval_seconds`, under GitHub's limit of 100 per minute), and reads PyPI packages from their `pkg:pypi` package URLs. A repository keeps the first rule it fails: `SBOM_UNAVAILABLE`, `NO_WEB_FRAMEWORK` (no package from `sbom.web_frameworks`), or `NO_LOCK_MATCH` (more than `sbom.max_pypi_packages` packages only sets `large_environment`); otherwise `PASS`. `sbom/matches.jsonl` gives, for each CVE of a distribution the repository was found for, `LOCK_MATCH` (a locked affected version), `NO_MATCH`, `UNPINNED` (declared without a version) or `NOT_IN_SBOM`. The dependency graph is GitHub's current view, so Step 3c re-reads the dependency file at the last commit before the cutoff before any source is downloaded. `SBOM_UNAVAILABLE` (404: GitHub keeps no dependency graph, mostly for repositories created in 2025-2026) does not exclude a repository; Step 3c reads its files directly.

## Confirm pairs at the cutoff and order repositories (Step 3c)

`step03c_lockfiles` lists, for every repository that passes the SBOM screen or has no SBOM, two levels of the git tree at `head_before_cutoff` under the root and the folders where Step 3a found a dependency file, then reads every dependency file there (at most `lockfiles.max_files`), all through GitHub GraphQL `object(expression: "<commit>:<path>")` with many repositories per request (`raw/github/graphql/tree/`, `raw/github/graphql/blob/`). A repository keeps the first rule it fails: `FILES_UNAVAILABLE`, `NO_WEB_FRAMEWORK` or `NO_PASSING_PAIR`. More than `sbom.max_pypi_packages` packages no longer excludes a repository (in the SBOM screen either): it is labelled `large_environment`, and its pairs are reported in the Discussion when the environment does not install or the call graph does not converge. A (CVE, repository) pair keeps the first of `NOT_LOCKED_AT_CUTOFF`, `RELEASE_UNAVAILABLE` (no archive of the locked release could be read from PyPI into `raw/pypi-files/` and checked against its SHA-256), `VF_NOT_PYTHON` (no VF of the CVE is a `.py` module in the release; a module shipped only compiled does not count) and `VF_NOT_IN_VERSION` (no Step 1 vulnerable function of the CVE is defined, by file and qualified name, in the locked release). A release with platform wheels or compiled files is kept and labelled `compiled_parts`; a pair whose VF module has a compiled alternative of the same name (`http_parser.py` and `_http_parser.pyx`) is labelled `compiled_twin`, analysed with the Python path and reported in the Discussion. Pairs also carry labels that select nothing: `direct` or `transitive`, depth in the lockfile graph, and `runtime`, `dev` or `unknown` scope.

`lockfiles/selection.jsonl` orders passing repositories greedily: most CVEs not yet covered, then most distinct vulnerable distributions, then fewest Python bytes. Once every CVE is covered, each next repository is the one that locks the most (distribution, version) releases already locked by the repositories before it (`shared_releases`), then the most passing CVEs, then the same ties. Later steps take repositories in this order.

The sharing rule was added on 2026-12-10, before any Step 4 result. The earlier rule ordered the repositories after full coverage by passing CVEs, so release sharing appeared only near the end of the order. On the v8 pairs the first 90 repositories (full coverage) are unchanged; for the first N repositories (releases, releases locked by at least 2 repositories, pairs on such releases, CVEs with at least 2 repositories):

| N | Earlier order | Sharing order |
|---:|---|---|
| 90 | 172, 14, 29, 105 | 172, 14, 29, 105 |
| 120 | 208, 30, 78, 129 | 190, 39, 115, 125 |
| 150 | 225, 46, 131, 144 | 214, 55, 163, 132 |
| 200 | 260, 67, 192, 174 | 225, 73, 231, 150 |
| 300 | 311, 93, 278, 189 | 259, 101, 336, 185 |
| 466 | 375, 128, 415, 208 | 375, 128, 415, 208 |

The sharing order puts more pairs on shared releases and needs fewer distinct releases to build at each point, at the cost of fewer CVEs with two or more repositories until the end of the order. Python size is a ranking key here, not an early exclusion (`repo_screen.python_bytes_max` is 10 MB). A repository whose call graph does not converge within the analysis bounds is reported and discussed, not counted as reachable or unreachable.

```powershell
uv run --no-project --with-editable . --env-file .env python -m experiments.reachability_pipeline.step03c_lockfiles --work artifacts/pipeline_runs/reachability-v8 --fetch
```

## Capture sources and freeze the cohort (Step 4)

```powershell
# Trial: the first 10 repositories in greedy order, with size, time and an estimate for all; seals nothing
uv run --no-project --with-editable . --env-file .env python -m experiments.reachability_pipeline.step04_screen --work $work --fetch --probe 10
# Full run: seals the `screen` stage
uv run --no-project --with-editable . --env-file .env python -m experiments.reachability_pipeline.step04_screen --work $work --fetch --workers 4
# Library classification (Step 4.1b): the agent's labels prefill the sheet; a person reviews it
$agent = "experiments/reachability_pipeline/library_review/agent_labels.csv"
uv run --no-project --with-editable . python -m experiments.reachability_pipeline.step04_library --work $work --agent $agent --export library-review.csv
uv run --no-project --with-editable . python -m experiments.reachability_pipeline.step04_library --work $work --agent $agent --review library-review.csv
# Freeze the cohort: seals the `downstream` stage
uv run --no-project --with-editable . python -m experiments.reachability_pipeline.step04_screen --work $work --freeze
```

Step 4 takes every repository that passed Step 3c, in the Step 3c greedy order, at the commit Step 3c pinned (`head_before_cutoff`), with the (CVE, repository) pairs that passed there. It does not screen metadata, activity or version locks again: Steps 3b and 3c apply those rules at the same commit. Rewritten on 2026-12-10, before any Step 4 result; the earlier version read the withdrawn `step03_discovery` stage and screened activity over 90 days, repository size and manifests a second time.

For each repository:

1. The commit and its tree ID are read through GraphQL, `screen.commit_batch_size` commits per request. A commit GitHub no longer serves is `COMMIT_UNAVAILABLE`.
2. The source archive at the commit is captured (`SOURCE_UNAVAILABLE` if it cannot be read).
3. Runtime Python files (outside test, doc, example and vendor folders) are scanned with `screen.web_patterns`, which cover the web frameworks and MCP servers. A repository without an entry point is `OUT_OF_SCOPE_APP_TYPE`; one with an entry point is `PINNED_IN_SCOPE` and keeps the file and line as evidence.
4. A passing repository may be a library (a framework extension, SDK or toolkit) rather than an application. It is flagged (`library_flag`) when the project name in its root `pyproject.toml` has a release on PyPI uploaded before the cutoff and PyPI links it to this repository (`published_on_pypi`; the PyPI JSON is captured under `raw/pypi/projects/`), or when the repository name starts with one of `screen.library.name_prefixes` followed by `-`, `_` or `.` (`name_prefix`). A flag decides nothing by itself; see the classification below.
5. Labels, which select nothing:
   - `mcp_server` when a dependency manifest Step 3c read (`pyproject.toml`, `requirements*.txt` or `Pipfile`, not a lockfile) declares one of `screen.mcp.distributions`. The manifest is read from the source archive at the same commit.
   - For MCP servers, `transport` is `http` when a runtime file matches `screen.mcp.http_patterns`, and `stdio` otherwise. MCP servers are in scope whatever their transport; reports can set the `stdio` group apart.
   - `large_environment` is carried over from Step 3c.

**Library classification.** On the v8 cohort 108 repositories would be flagged (90 published and linked, 18 by name); they include libraries such as djoser and requests-cache, but also applications distributed through PyPI such as OpenLLM and MCP servers, and PyPI classifiers do not separate the two. So an agent labels every flagged repository as APPLICATION, LIBRARY or OTHER (runnable but not a service: a command-line tool, scaffolder, data pipeline or set of examples), following [library-codebook.md](../protocol/library-codebook.md), with a note giving its evidence; the labels are in `library_review/agent_labels.csv`. `step04_library --agent ... --export` writes the review sheet with the agent's label prefilled; a person reviews every row and writes a note for every change; `--review` seals the stage with CONFIRMED or CHANGED per repository and reports agreement and Cohen's kappa between the agent and the review (not independent, since the reviewer sees the agent's label). Decided on 2026-12-10, before any Step 4 result. On v8 the agent labelled 45 APPLICATION, 57 LIBRARY and 6 OTHER; unchanged, that leaves 403 repositories, 1,475 pairs and 337 CVEs.

**Freezing the cohort.** `--freeze` reads the sealed `screen` stage and, when any repository is flagged, the `library` stage, which must cover exactly the flagged repositories. LIBRARY repositories leave the cohort as `OUT_OF_SCOPE_LIBRARY`, OTHER ones as `OUT_OF_SCOPE_APP_TYPE`.

The development cohort takes `screen.dev_repos` passing repositories in `rank(seed, "dev", repo_id)` order, only from repositories whose removal leaves every CVE covered by the rest, so it removes no CVE from the results. A first pass takes at most one repository per entry-point kind in `screen.dev_frameworks` not yet covered; the remaining places are filled in the same order. The other passing repositories form the primary cohort `cve_discovery`, in greedy order.

Outputs:

- `screen/repo_screening.jsonl`: every repository with its status, captures, entry-point evidence, library flag and labels.
- `screen/report.json`: statuses, frameworks, MCP servers by transport, library flags by reason, archive size.
- `library/labels.jsonl` and `library/report.json`: the agent's label and note, the reviewed label (CONFIRMED or CHANGED) with its note, agreement and kappa.
- `downstream/projects.jsonl`: the frozen cohort, with the project fields the runtime-profile stage reads.
- `downstream/pairs.jsonl`: the Step 3c pairs of cohort repositories, with their cohort and labels.
- `downstream/report.json`: statuses including `OUT_OF_SCOPE_LIBRARY`, primary pairs (all and counted, without `compiled_twin` and `large_environment`), and CVEs that Step 3c covered but the primary cohort no longer does.

`--probe N` captures the first N repositories, prints the archive size and capture time of each with an estimate for all of them, and seals nothing. The raw captures it makes are reused by the full run.


### Step 4.3: install environments

```powershell
# Trial: the first 2 repositories in greedy order, nothing sealed
uv run --no-project --with-editable . --env-file .env python -m experiments.reachability_pipeline.step04c_install --work $work --run --probe 2
# Full run (network and Docker): seals the `install` stage
uv run --no-project --with-editable . --env-file .env python -m experiments.reachability_pipeline.step04c_install --work $work --run
```

`step04c_install` reads the sealed `pins` stage. Since v16 (`install.scope: full`, `install.build_sdists: all`) each repository installs its whole environment, so that reviewed paths can pass through packages that do not depend on the vulnerable one (servers, libraries that call back into plugins). Up to v15 each repository installed only its dependency slice (`install.scope: slice`): the vulnerable releases its environment installs and every package that depends on one of them, following the lockfile edges Step 4.2 records or the `# via` notes of the cutoff resolution; a call path to a vulnerable function can only pass through these packages. Repositories without edges install everything (`FULL_NO_EDGES`), and the development cohort and `install.full_sample_repos` seeded repositories install everything (`FULL`) to check the slice. It installs each repository, in greedy order, in Docker `linux/amd64` on `install.image` for its Python version, from wheels only, with `uv pip install --no-deps --no-index --offline`. Repositories without a lockfile are first resolved at the cutoff inside the same image (`uv pip compile --exclude-newer`); when their pins conflict they are labelled `PINS_ONLY` and their exact pins are installed as they are. Each wheel is chosen from the PyPI index by tag priority (CPython on manylinux x86_64 up to the image glibc), uploaded before the cutoff and within the lockfile hashes, and downloaded once into the shared store `raw/wheels/`. Each repository records wheels, cache hits, bytes downloaded and from the store, and download and install time; `--cold` rebuilds `install.cold_rebuild_repos` seeded repositories from an empty store. A package of the slice without a compatible wheel is built from its sdist (`install.build_sdists: slice`, from v11) once per sdist and Python version, with `uv build --wheel` inside the target image (network on for build requirements no newer than the cutoff, no C compiler), and labelled `BUILT_FROM_SDIST`; repositories without edges build only their vulnerable releases. From v12 a `.tar.bz2` sdist is built too, a wheel tagged with the image's own `linux_x86_64` platform fits, and a failed build is tried once more with build requirements no newer than the later of the sdist upload and the Python release (`install.build_retry: era`); each attempt keeps its log. A pair whose vulnerable release is not installed is `ENV_INCOMPLETE`. Step 4.2 picks the Python version that installs the most pairs and, on a tie, the one with a compatible wheel for the most of them (`pins.prefer_wheels`, from v11; `step04b_pins --fetch` captures a missing PyPI index). Every repository's result is written once and replayed later. Outputs: `install/projects.jsonl`, `install/report.json` and one `installed.json` per repository, in the `installed` format `step04_profiles` reads.

`step04_profiles` (Step 4.4) without `--profiles` reads the sealed `downstream` and `install` stages and writes one analysis scope per installed repository. It scans the Python files of the pinned source archive with `pyshare.analysis.project.entrypoints.scan_project` and keeps the types in `entrypoints.types` (tests are not entry points). Directories named in `entrypoints.exclude_dirs` (`tests`, `docs`, `examples`, `benchmarks` and their variants, as `experiments/protocol/entrypoint-policy.md` lists them) are pruned at any depth (from v14); application size still counts them, because the analyzers load the whole application tree; an entry point counts when its qualified name is defined in exactly one application file, and the rest are listed as `entry_points_unresolved`. A repository without any is `NO_ENTRY_POINT`. Every package of the repository's `installed.json` is checked against its PyPI origin (hash, upload before the cutoff, `Requires-Python`, a wheel tag of the target); a wheel built from an sdist keeps the sdist as origin and the built wheel as the source the analyzer reads. A package file under an application path is shadowed by the application, as on `sys.path`, and the same bytes shipped by two packages (a namespace `__init__.py`) count once; only different bytes at one path are a `SOURCE_PATH_COLLISION`. Each scope keeps the Step 4.3 pair checks, missing packages and install scope. Outputs: `profiles/runtime_profiles.jsonl`, `profile_audit.jsonl`, `active_locks.jsonl` and `report.json`. The `--profiles` mode for reviewed captures is kept for older workspaces.

## Withdrawn: second discovery pass

A second pass for CVEs left without a screened repository was registered on 2026-12-09 (commit `b72421d9`, block `top_up`). It would have read the rest of each captured search page for those distributions after Step 4. It was withdrawn the same day, before any Step 4 result existed, when Step 3 changed from reading 10 hits per distribution and file kind to reading the whole page: with every captured hit already read, the second pass has nothing left to do. On the 283 distributions searched at that time, 952 of 1,415 distribution and file-kind pairs had more than 10 hits.

## Configure and run collection on Windows

Set `GITHUB_TOKEN` in the Git-ignored `.env` at the repository root for live GitHub requests. On a fresh checkout, create the local file from the template.

```powershell
if (-not (Test-Path -LiteralPath '.env')) {
    Copy-Item -LiteralPath '.env.example' -Destination '.env'
}
notepad .env
```

The PowerShell scripts load the root file through uv for live runs. Set `UV_ENV_FILE` to supply a different file. [uv environment file option](https://docs.astral.sh/uv/reference/cli/#uv-run--env-file)

Run the following checkpoints from the repository root in PowerShell 7. Keep the same `-WorkDir` for a capture and review each report before continuing.

```powershell
$work = Join-Path $PWD 'artifacts\pipeline_runs\reachability'
$captureArgs = @{ WorkDir = $work }

# 1. Freeze the CVE and PyPI release evidence
.\experiments\reachability_pipeline\run_collection.ps1 -Step 1 @captureArgs

# 2a. Acquire and deduplicate the GitHub Search frame
.\experiments\reachability_pipeline\run_downstream_eda.ps1 -DiscoveryOnly @captureArgs

# 2b. Screen a seeded sample after reviewing discovery coverage
.\experiments\reachability_pipeline\run_downstream_eda.ps1 @captureArgs
```

| Checkpoint | Evidence to retain under `$work` | Report to review |
|---|---|---|
| CVE and PyPI snapshot | `protocol.json`, `cves/`, and the archived CVE, advisory and PyPI inputs in `raw/` | `cves/collection-summary.json` |
| GitHub discovery | `downstream-eda-filtered/protocol.json`, `downstream-eda-filtered/discovery/`, and the raw search pages and receipts | `downstream-eda-filtered/discovery/report.json` |
| Screening | `downstream-eda-filtered/` and the raw repository metadata, default-branch commits and trees | `downstream-eda-filtered/report.json` |
| Explicit cohort selection | `downstream/selection_plan.json`, `downstream/projects.jsonl`, the manifest and source archive receipts | `downstream/manifest.json` |

Step 1 uses every row in the repository's CVE-to-VF seed, the same CVE List and reviewed advisory commits as the pilot, and PyPI Simple Index records captured in the workspace. Use `-CveArchive` to supply the complete codeload ZIP from the pinned revision. The five-record pilot ZIP is insufficient for this step.

Discovery takes normalized distribution names with valid claims from the frozen CVE scope. For each package, GitHub searches the README for the evidence terms in `discovery.readme_evidence_terms`, by default `pip install <package>`, `uv add <package>`, `poetry add <package>`, or `pypi.org/project/<package>`. Each query uses `discovery.repository_scope`, with `pushed:>=` set to `activity_window_days` before the cutoff. If the combined search terms exceed the query length limit, the collector searches for each phrase and deduplicates the combined results. This EDA frame covers documented package references. Projects that declare the dependency only in a manifest can be absent from the frame.

Discovery bounds repository creation time by the cutoff and captures pages of up to 100 results. Queries at the 1,000-result ceiling are split into disjoint creation-time ranges. The report records deduplicated counts, keyword overlap, and coverage exceptions. The exact queries and responses are retained with receipts in `raw/github/downstream-eda-filtered/`. When an original keyword capture exists, filtered Discovery reuses its creation-time bound if that bound precedes the cutoff, and saves its own protocol and receipts. The original keyword search can be replayed but not started again. The report sets `search_window_exceeds_cutoff` for a replayed capture whose bound falls after the cutoff.

After each Search page, the console shows the current keyword, query status and match count for the current range, page counts, valid rows before deduplication, unique repository IDs, and the count and share of duplicate rows.

Screening checks up to `discovery.screen_limit` candidates ordered by `rank(seed, "repo", repo_id)`. It records repository archive status and pins the default branch at the last commit before the cutoff. A head committed at or after the cutoff is replaced by the newest commit that the commits API lists with `until=<cutoff>`, and `revision_source` records `head_before_cutoff` or `history_walk`. The API orders that list by history rather than first parent. Repositories created after the cutoff are screened out. The row keeps the pinned SHA, committer date and the tree used to check Python source and dependency manifests. Package exposure is evaluated later against the resolved environment and the affected PyPI release. The report gives the screening outcomes, size distributions, and proposed screening budget for the main cohort.

## Freeze the GitHub Search cohorts after EDA

Review the filtered screening report and set `$mainQuota` and `$devQuota` to the chosen limits. Run the explicit selection command from the prepared collector environment.

```powershell
python -m experiments.reachability_pipeline.step03_cohort --work $work --repo-limit $mainQuota --dev-limit $devQuota --fetch
```

Selection takes up to the main quota of `ELIGIBLE_PROJECT` rows in the EDA seed order. It then ranks the remaining repo IDs with the `dev` namespace and takes up to the development quota. Reserve enough eligible repositories for development when choosing quotas for a benchmark with calibration. The manifest reports the quotas and the actual counts.

`downstream/selection_plan.json` records the seed, input manifest hashes, selected repo IDs, commit SHAs and tree SHAs before source capture starts. `--fetch` allows requests for missing archives at those exact commits. Archive failures keep their slots and receipts. The stage publishes `downstream/projects.jsonl`, `manifest.json` and `manifest.sha256`. Step 4 reads those projects, Step 5 calibrates on `dev`, and Step 6 samples the primary cohort declared in the manifest as `github_search_eda`.

## Replay a frozen capture

Copy the complete workspace and check out the exact pipeline source used for capture. For a dirty checkout, include the relevant local changes and untracked pipeline files when saving the source. Share `.env.example` as the configuration template. Retain the raw response bodies and receipts with the manifests.

When the bundle includes `runner/toolchain.json` and `runner/requirements.txt`, use the recorded Python version and package pins with both PowerShell scripts. Prepare the uv cache once on a fresh machine before using `-Offline`. [uv runner options](https://docs.astral.sh/uv/reference/cli/#uv-run)

```powershell
$toolchain = Get-Content -LiteralPath (Join-Path $work 'runner/toolchain.json') -Raw | ConvertFrom-Json
$env:UV_PYTHON = $toolchain.python
$captureArgs.RunnerRequirements = Join-Path $work 'runner/requirements.txt'
$pinHash = (Get-FileHash -LiteralPath $captureArgs.RunnerRequirements -Algorithm SHA256).Hash.ToLowerInvariant()
if ($pinHash -ne $toolchain.requirements_sha256) {
    throw 'Collector requirements hash mismatch.'
}

uv run --no-project --with-editable . --with-requirements $captureArgs.RunnerRequirements python --version
```

Check the saved evidence, then replay the completed checkpoints offline. If the bundle has collector pins, include them for the verification step as well.

```powershell
$verifyArgs = @('run', '--no-project', '--offline', '--with-editable', '.')
if ($captureArgs.RunnerRequirements) {
    $verifyArgs += @('--with-requirements', $captureArgs.RunnerRequirements)
}
uv @verifyArgs python -m experiments.reachability_pipeline.step09_lookup --work $work --verify

.\experiments\reachability_pipeline\run_collection.ps1 -Step 1 -Offline @captureArgs
.\experiments\reachability_pipeline\run_downstream_eda.ps1 -DiscoveryOnly -Offline @captureArgs
.\experiments\reachability_pipeline\run_downstream_eda.ps1 -Offline @captureArgs
```

For a completed cohort capture, replay the selection with its saved quotas and archive receipts.

```powershell
$selection = Get-Content -LiteralPath (Join-Path $work 'downstream/selection_plan.json') -Raw | ConvertFrom-Json
uv @verifyArgs python -m experiments.reachability_pipeline.step03_cohort --work $work --repo-limit $selection.repo_limit --dev-limit $selection.dev_limit
```

The saved `manifest.sha256` for each collection checkpoint is the expected SHA-256 of its `manifest.json`. Offline replay uses the saved bytes and checks write-once outputs. A new capture in a fresh workspace records its own GitHub results and capture times.

For a completed capture using the original keyword search under `downstream-eda/`, add `-LegacySearch` to the offline Discovery or screening command to select those receipts explicitly.

## Checkpoints after screening

The runtime-profile stage consumes the frozen `downstream/projects.jsonl` with selected repo and commit IDs and hashed source archives.

| Checkpoint | Evidence to retain |
|---|---|
| Cohort and runtime | Selection rules and membership, commit and source archive hashes, lockfiles, resolver and marker environment, installed wheel hashes and profile manifests |
| Calibration and queries | Calibration trials and limits, runtime fingerprint, reviewed VF bindings, query IDs, sample and review queue |
| Reviews | Reviewer inputs, path or frontier evidence, disagreements and adjudicated labels |
| Evaluation | Run manifest, backend and runtime fingerprints, query order, budgets, outcomes and timings |

See the stage commands below for those inputs. Replay calibration using the saved trials for the same profiles and runtime. For repeated timing runs, choose a new run name and retain its runtime fingerprint.

## Stage entry points

| Module | Inputs | Outputs |
|---|---|---|
| `step01_cves` | CVE-to-VF seed, pinned reviewed OSV archive, CVE List snapshot, PyPI file records | CVE scope, affected file hashes, VF candidates, exclusions |
| `step02_cve_sample` | Step 1 snapshot, `cve_sample` protocol block, pinned MITRE CWE catalog, PyPI JSON metadata of the newest affected release | Frame with eligibility, the full eligible CVE set labelled by weakness group, severity and package type, and counts |
| `step04_screen` | Step 3 candidates, `screen` protocol block, GitHub metadata, branch heads, history, trees, manifests at the revision and source archives | Repository screening with reasons, web-scope evidence, development and primary cohorts in `downstream` |
| `step03_discovery` | CVE set, Step 1 affected versions, `code_search` protocol block, GitHub code search pages and blobs | Search audit, parsed dependency files, per-CVE match levels and candidates |
| `step02_eda` | Frozen CVE package list, GitHub Repository Search and default-branch snapshots | Search frame, screening of up to 300 candidates and an EDA report |
| `step03_cohort` | Frozen filtered EDA, declared quotas and pinned source archives | Primary and disjoint development cohorts with a hash-linked selection plan |
| `step02_downstream` | GH Archive hourly evidence and GitHub metadata, tree and source snapshots | Independent activity frame and optional development capture |
| `step03_comparison` | Frozen activity heads, CVE distribution roster, reverse index or GitHub Search pages, optional deps.dev export | Alternative cohorts and page or screening audit |
| `capture_runtime` | Hashed lock export, prepared installation and its wheelhouse | Verified active lock, installed inventory and copied wheels |
| `step04_profiles` | Selected project snapshots and the Step 4.3 installation (or reviewed runtime captures with `--profiles`) | Entry points, verified environments, installed packages and scope sizes |
| `step05_calibrate` | Development profiles and compute budget | App, package and environment limits and recorded trials |
| `step06_queries` | Frozen captures and approved release VF bindings | Exposures, query IDs, stratified sample, review queues and reuse workload |
| `step07_reviews` | Independent scored source reviews | Adjudicated labels and reviewer ledger |
| `step08_evaluate` | Frozen query workload and optional independent labels | Tool decisions, traces, time, memory, source coverage and cache reuse |
| `step09_lookup` | One CVE, repo, package or query ID | Joined evidence, or integrity verification with `--verify` |

### Collect an independent activity frame for comparison

Use a reviewed Git archive from `github/advisory-database` and a CVE List V5 baseline captured for the cutoff. `--advisory-git` or `--cve-git` can archive a full commit already available in a local Git checkout. Provide the full SHA so the script can validate the advisory Git archive comment and check the date when archiving from Git. Use `--cve-source-url` to record the baseline's release URL and keep its acquisition date with the archive. The default input seed is `data/pyshare_cve_vf_benchmark.jsonl`.

```powershell
$work = 'artifacts/pipeline_runs/reachability-activity'
$advisorySha = '<full SHA of the pinned advisory commit>'
python -m experiments.reachability_pipeline.step01_cves --work $work --advisories reviewed.zip --advisory-revision $advisorySha --cve-list cve-list.zip --fetch
python -m experiments.reachability_pipeline.step02_downstream --work $work --screen-limit 1000 --dev-limit 20 --fetch
python -m experiments.reachability_pipeline.step03_comparison --work $work --reverse-pages 150 --github-pages 100 --screen-limit 1000 --fetch
```

The command numbers are examples of operational budgets. Register the actual screening, page and development budgets before acquisition. The activity protocol defaults to activity observed in November 2026 UTC, seed `pyshare-reachability-v1`, and at most 97 projects and 97 reviewed queries. Each raw response records the request, capture time, content hash and outcome. The comparison uses the activity workspace's saved default-branch heads and keeps unfinished pagination and incomplete search shards visible. Existing activity captures use `activity` as the primary sample cohort on replay.

A protocol can set `"activity_archive_source": "opendigger"` to use the independently collected OpenDigger hourly archives with the same push-event filters. Keep this in a separate workspace from the GH Archive cohort. Step 2 captures the provider manifest and verifies its compressed size and SHA-256 before reading the events. Optional UTC hour boundaries `activity_archive_start` and `activity_archive_end` select the hourly files by provider archive time. The event's `created_at` must still fall between `activity_start` and the exclusive `cutoff`.

Supply `--alfadel python-projects-dataset.csv` to include the historical cohort as another comparison. Extract the CSV from the versioned dataset archive and preserve its original checksum. The comparison applies the same activity and pinned-commit rules to that catalog.

For deps.dev, export JSONL from `bigquery-public-data.deps_dev_v1.Dependencies` at one `SnapshotAt` before the cutoff. Keep `System=PYPI`, `Dependency.System=PYPI` and rows whose dependency name and version occur in `cves/affected_releases.jsonl`. Include `SnapshotAt`, `System`, `Name`, `Version`, `Dependency`, `MinimumDepth` and `relatedProjects` from the version metadata. A source relationship uses `relationType: SOURCE_REPO` and `projectKey.id: github.com/OWNER/REPO`. Pass the export with `--deps-dev` and the timestamp with `--deps-dev-snapshot`. Reverse discovery results are candidate evidence and use the common GH Archive rule to verify the downstream head.

### Capture a runtime profile

Create one `profiles.jsonl` row per selected repo and commit with an evidenced default profile. The step accepts normalized runtime evidence from a prepared uv, Poetry or pip environment. It can also read real `pip inspect` and `pip install --report` JSON. All report and file references are `{path, sha256}`, relative to the input JSONL. The lockfile and application prefix are paths inside the GitHub source archive and include its wrapper directory when present.

| Profile field | Required evidence |
|---|---|
| `repo_id`, `commit_sha` | Exact keys from `downstream/projects.jsonl` or `comparison/projects.jsonl` |
| `lockfile`, `lockfile_sha256` | Lock at the recorded commit |
| `profile` | `name`, `command`, `application_prefix`, and qualified `entry_points` |
| `profile_evidence` | Capture of the profile documentation or deployment configuration |
| `environment` | `python_version`, `image_digest`, `resolver`, `python_abi`, `sys_platform`, `platform_machine`, `wheel_tags`, plus the active extras, groups and markers |
| `active_lock` | JSON with the same `environment`, `lockfile_sha256` and exact `packages` |
| `installed` | JSON with the same `environment`, exact `packages` and `capture_method` |
| `pip_inspect`, `pip_install_report` | Alternative to `installed`. `bootstrap_packages` explicitly identifies bootstrap tools in the inspection when needed |
| `wheels` | Map from installed wheel SHA-256 to a file reference. A PyPI wheel may also be retrieved by its locked hash when `--fetch` is enabled |

Each package in the inventory has `distribution`, `version`, `artifact_sha256`, and optionally `dependency_type` with value `direct`, `transitive`, or `unknown`. A captured sdist installation can provide `built_wheel_sha256` in the installed inventory and the built file in `wheels`. This links the installed source to its original PyPI sdist. A release with missing source remains in the exposure audit.

The wheel-based helper can create the neutral evidence from a hashed requirements export made by the project's locked resolver. Supply `environment.json` with the target's complete PEP 508 marker environment in `markers`, supported `wheel_tags`, and the same fields listed above. The helper compares installed files and `.dist-info` metadata against the exact hashed wheels. It reads a prepared environment without executing the application. Log the resolver command and version in the profile evidence. Use `direct_dependencies` for an explicit normalized direct set when available.

```powershell
python -m experiments.reachability_pipeline.capture_runtime --export runtime-requirements.txt --lockfile uv.lock --environment environment.json --site-packages captured-env/Lib/site-packages --wheelhouse wheelhouse --output evidence/runtime
python -m experiments.reachability_pipeline.step04_profiles --work $work
python -m experiments.reachability_pipeline.step05_calibrate --work $work --worker-hours 8 --scheduled-slots 240 --memory-mib 1536
```

The calibration example allocates 8 worker-hours across 240 scheduled jobs, yielding 120 seconds per job. Declare the actual budget and machine before measuring. The memory limit is checked using worker RSS samples. The calibration locks the largest passing size prefix per dimension. From v15 (`queries.size_caps: label`) these caps estimate what the budget can run and label each scope `WITHIN_CALIBRATION`, `OVER_CALIBRATION` or `UNCALIBRATED` (`size_class` in `scope_sizes.jsonl` and on every query); a scope above them stays eligible, and a backend that runs out of budget abstains. Only outcomes that make the question unanswerable drop a pair. Workspaces up to v14 keep the earlier rule, `SIZE_OUT_OF_SCOPE`. `--trials` can import an archived `trials.jsonl` from another workspace with its original calibration `manifest.json` beside it. Keep the original measurements for exact replay.

A file that does not parse (a Python 2 leftover, a template, a fixture with deliberate syntax errors) is skipped by the entry-point scanner, the size counts and PyShare alike, and does not fail its scope: Python cannot import it, so it lies on no call path. Each scope records how many such files it has, and `queries/` reports the counts in its size rows. A VF whose file does not parse fails its binding as `VF_VERIFICATION_FAILED`.

### Freeze VF bindings and adjudicate queries

```powershell
python -m experiments.reachability_pipeline.step06_queries --work $work --preview
python -m experiments.reachability_pipeline.step06_queries --work $work --vf-bindings vf-bindings.jsonl
python -m experiments.reachability_pipeline.step07_reviews --work $work --reviews reviewed-queries.jsonl
```

From v16 (`queries.universe: study_pairs`) Step 6 queries only the Step 3c (CVE, repository) pairs the target installs (Step 4.2 `ACTIVE` or `PINNED_FOR_RESOLUTION`); every other installed affected release is kept in `exposure_audit.jsonl` as `OUTSIDE_STUDY_PAIRS`, and the direct or transitive stratum comes from the Step 3c lockfile graph. `queries.max_per_repo` caps sampled queries per repository (null until the pilot).

```powershell
python -m experiments.reachability_pipeline.step06_vf_map --work $work --out vf-review
```

`step06_vf_map` drafts the bindings without the calibration stage: for each affected release to query it verifies every Step 1 VF candidate in the installed wheel, dropping upstream layout folders (`src/`, `python3/`) that are not part of the import path, and writes `vf-bindings-draft.jsonl` with its evidence `vf-map-evidence.jsonl`. Releases whose candidates all verify are drafted `CONFIRMED`; a reviewer fills `reviewer` everywhere and settles the rest as `CONFIRMED`, `REMAPPED` (targets edited to the renamed or moved function) or `ABSENT` (`targets: []`, `complete: true`: no VF of the CVE in this release). Only `ABSENT` drops a pair, as `VF_ABSENT_IN_RELEASE`. Anchoring skips `typing.overload` stubs.

Review `vf_preview/vf_review_queue.jsonl` against the exact installed source. A VF binding JSONL row contains `cve_id`, `distribution`, `version`, `artifact_sha256`, `reviewer`, `complete`, an `evidence` file reference, and `targets` entries with `file` and `qualified_name`. Use the actual wheel member path. The binder verifies wheel identity and records the definition hash and line range. The query builder publishes all confirmed exposures and a sample of eligible queries from the frozen primary cohort. Its manifest reports nested `exposure_levels`. `EXPOSURE_CONFIRMED` requires the installed artifact hash, a PyPI origin and a compatible Python and platform. `ARTIFACT_MATCH` adds affected files that the profile's Python or platform cannot install. `LOCK_MATCH` adds locks without a verified environment or PyPI origin. It records scope and size failures in the same cohort.

`step07_agent` supports agent-first reviews. `--packets --all` writes one folder per ready query and the scope sources, `--refs` finds callers, `--check` verifies a proposed path (full `query_id`, existing functions, the exact line of every call), and `--sheet` gathers all answers into a review sheet. Agents follow [path_review/AGENT.md](path_review/AGENT.md). Their answers are drafts until a person reviews the sheet.

Give two independent reviewers `queries/review_queue.jsonl` with the pinned evidence. Each review JSONL row requires `query_stage_id` from `queries/manifest.json`, `query_id`, `reviewer`, `decision`, `reason`, and an `evidence` file reference. Use `REACHABLE` with a root-to-VF `path` and `target_vf_id`. Use `UNREACHABLE_IN_SCOPE` with `frontier_complete: true` and all `covered_vf_ids`. Use `UNKNOWN` for incomplete evidence. A third reader can submit `role: adjudicator` when the two decisions disagree. A new review release can use `--name reviews-v2`.

### Evaluate and inspect

```powershell
python -m experiments.reachability_pipeline.step08_evaluate --work $work --name run-cold --backend pyshare --backend pyflow --backend pycg --reviews reviews
python -m experiments.reachability_pipeline.step08_evaluate --work $work --name run-reuse --backend pyshare --policy progressive-shared --workload reuse
python -m experiments.reachability_pipeline.step09_lookup --work $work --cve CVE-2025-43859 --reviews reviews --run run-cold
python -m experiments.reachability_pipeline.step09_lookup --work $work --verify
```

Use `--repo`, `--package` with optional `--version`, or `--query-id` for other views. Each evaluation starts from recorded source with an empty analysis cache. PyShare `project-local` retains summaries within a project environment. `eager-shared` builds compatible import-root summaries before queries and includes that time in the total. `progressive-shared` requests the same summaries as the search encounters their import roots. Reuse records the package key, API demand, actual reads and builds, and stored bytes. PyFlow and PyCG run fresh from the same staged source. A backend timeout or missing graph evidence is an abstention and does not change the reference label.

Copy the frozen workspace with its raw evidence and exact analysis code revision for reproduction. Use `step09_lookup --verify` before replay. The collected membership, query IDs and labels are content-addressed. Repeated timing runs use distinct run names and record the runtime fingerprint. The [offline regression fixture](../../tests/unit/test_cve_reachability_pipeline.py) exercises the whole pipeline on temporary inputs.
