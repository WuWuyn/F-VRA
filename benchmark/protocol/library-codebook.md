# Codebook: application, library or other (Step 4.1b)

Every repository that Step 4 flags as a possible library is labelled before any
environment or reachability result. An agent labels it first, with a short
note giving its evidence; a person then reviews every label (decided
2026-12-10). The evidence is the repository at the pinned commit (`source_url`
in the sheet): its README, its file tree, its `pyproject.toml`, and its PyPI
page if it has one.

## Question

Is this repository's own code a **service someone deploys and runs**, **code
other projects import**, or **something runnable that is not a service**?

## Labels

**APPLICATION** (stays in the cohort): the repository is itself a deployable
service:

- a web site or web application (it has its own settings, URLconf, app factory
  or ASGI/WSGI app that serves users);
- an HTTP or GraphQL API that is run as a server;
- an MCP server, over stdio or HTTP;
- another long-running server or bot that serves requests.

Publishing on PyPI does not make a repository a library: applications are often
installed with `pip install` and started with a console command.

**LIBRARY** (`OUT_OF_SCOPE_LIBRARY`): the repository's code is meant to be
imported by other projects:

- an extension, plugin or reusable app for a framework (django-…, flask-…, a
  DRF add-on, a Wagtail block);
- an SDK, API client or bindings;
- a framework, toolkit, or server that hosts other applications (an ASGI
  server used like uvicorn).

**OTHER** (`OUT_OF_SCOPE_APP_TYPE`): runnable, but not a service:

- a command-line tool, scanner, validator or deployment tool;
- a project generator (scaffolding command);
- a data pipeline run as commands;
- a collection of notes, snippets or separate examples rather than one
  application.

## Boundary cases

| Case | Label |
|---|---|
| Reusable Django app whose repository also holds a demo or example project | LIBRARY: the demo exists to show the library |
| Framework that ships a scaffolding command (`django-new`) | OTHER when the repository is only the generator; LIBRARY when it is the framework |
| Self-hosted product installed from PyPI and run as a server (OpenLLM, Gerapy) | APPLICATION |
| MCP server published on PyPI | APPLICATION |
| API client with a small CLI or HTTP front end around it | LIBRARY: the front ends are secondary |
| Starter template, boilerplate or reference application meant to be copied and run | APPLICATION |
| Discord or chat bot that runs as a long-lived service | APPLICATION |
| Cannot tell from the repository | the label the README's first sentence supports; write the doubt in `note` |

## Procedure

1. The agent's labels are kept in
   `experiments/reachability_pipeline/library_review/agent_labels.csv`
   (repo_id, repo, reasons, label, note), labelled on the v8 flags before any
   Step 4 result.
2. `step04_library --agent agent_labels.csv --export sheet.csv` writes the
   review sheet with the agent's label and note, and `label` prefilled. A
   flagged repository the agent file does not cover is listed with an empty
   label; the agent labels it before the review.
3. The reviewer checks every row, keeps or changes `label`, and writes a `note`
   for every change.
4. `step04_library --agent agent_labels.csv --review sheet.csv` seals the
   labels with CONFIRMED or CHANGED and reports agreement and Cohen's kappa
   between the agent and the reviewer. The reviewer saw the agent's label, so
   this measures how often the review changed it, not independent agreement.
