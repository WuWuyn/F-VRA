# Codebook: application or library (Step 4.1b)

Every repository that Step 4 flags as a possible library is classified by two
reviewers independently, before any environment or reachability result. Each
reviewer reads the repository at the pinned commit (`source_url` in the sheet),
its README, and its PyPI page if it has one.

## Question

Is this repository's own code a **service someone deploys and runs**, or **code
other applications import**?

## Labels

**APPLICATION**: the repository is itself a deployable service:

- a web site or web application (it has its own settings, URLconf, app factory
  or ASGI/WSGI app that serves users);
- an HTTP or GraphQL API that is run as a server;
- an MCP server, over stdio or HTTP;
- another server or bot whose runnable command serves requests.

Publishing on PyPI does not make a repository a library: applications are often
installed with `pip install` and started with a console command.

**LIBRARY**: the repository's code is meant to be imported by other projects:

- an extension, plugin or reusable app for a framework (django-…, flask-…, a
  DRF add-on, a Wagtail block);
- an SDK or API client;
- a framework or toolkit for building applications.

## Boundary cases

| Case | Label |
|---|---|
| Reusable Django app whose repository also holds a demo or example project | LIBRARY: the demo exists to show the library |
| Framework that ships a scaffolding command (`django-new`) | LIBRARY |
| Self-hosted product installed from PyPI and run as a server (OpenLLM, Gerapy) | APPLICATION |
| MCP server published on PyPI | APPLICATION |
| API client with a small CLI around it | LIBRARY: the CLI is a convenience |
| Starter template or boilerplate meant to be copied and run | APPLICATION |
| Cannot tell from the repository | the label the README's first sentence supports; write the doubt in `note` |

## Procedure

1. One blank sheet: `step04_library --export`. Each reviewer fills `label` and,
   when useful, `note`, without seeing the other sheet.
2. Disagreements are discussed; the agreed label and its reason go into the
   final sheet.
3. `step04_library --review A=... --review B=... --final ...` seals both sheets,
   keeps the pre-discussion labels for Cohen's kappa, and records the final
   labels. LIBRARY repositories leave the cohort as `OUT_OF_SCOPE_LIBRARY`.
