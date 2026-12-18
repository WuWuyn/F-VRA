"""Step 7 helper: case folders, a reference finder and a path checker for agent-first reviews.

An agent answers each review query (does an entry point of the application reach a frozen VF
through calls in the scope?) and a person reviews the answers, as for the VF bindings. The scope
is what the analyzers see: the application source and the wheels of the scope's packages.

- `--packets`: for the sampled queries (or `--all` ready ones), writes `scopes/<scope>/app`
  (the project's Python and config files), `scopes/<scope>.wheels.json` (the scope's wheels, which
  make up `site/`; `store/` keeps the Python files of each wheel in one file), and `queries/<query>/query.json` (repo, commit, CVE text, package, version, the frozen
  entry points with their files, and the frozen VFs with their location under `site/`).
- `--refs QUERY NAME`: every line in the scope that mentions NAME (the last part of a qualified
  name), with the enclosing function's qualified name; plus the import lines of NAME's module
  when NAME is qualified. The agent walks back from the VF one hop at a time with it.
- `--show QUERY FILE:START-END` and `--grep QUERY REGEX`: read and search the scope.
- `--check QUERY PATH.json`: verifies a proposed path: it starts at a frozen entry point, ends
  at a frozen VF, every function in it exists, and every edge names a line inside the caller
  that mentions the callee (or its class, for constructors and dunder calls). Edges declared
  `implicit` (framework dispatch, callbacks registered elsewhere) are reported for the reviewer.
- `--sheet SHEET.csv`: gathers every query's `decision.json`, re-checks positive paths and
  writes the review sheet and `agent-reviews.jsonl` in the Step 7 review format (without
  `query_stage_id`, which is added once the queries are frozen in the real run).

Every agent row also carries the content key (repo, commit, CVE, artifact), so it can be
matched to the frozen queries of a later workspace whose query ids differ.
"""

from __future__ import annotations

import ast
import csv
import io
import json
import mmap
import os
import re
import tarfile
import tokenize
import warnings
from bisect import bisect_right
from collections import Counter
from pathlib import Path, PurePosixPath

from packaging.utils import canonicalize_name

from pyshare.evaluation.reachability_run import _archive_sources

from .common import Workspace, jsonl, parser, print_result

CONFIG_SUFFIXES = (".py", ".toml", ".cfg", ".ini", ".txt", ".yaml", ".yml", ".json")
DECISIONS = {"REACHABLE", "UNREACHABLE_IN_SCOPE", "UNKNOWN"}
DUNDER_VIA_CLASS = {"__init__", "__new__", "__call__", "__post_init__", "__enter__", "__exit__"}
# One repository has one scope, so these identify a query across workspaces even when the
# scope id changes with the entry points.
KEY_FIELDS = ("repo_id", "commit_sha", "cve_id", "artifact_sha256")


def _safe(member: str) -> PurePosixPath | None:
    path = PurePosixPath(member)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        return None
    return path


def _extract_app(archive: Path, target: Path) -> None:
    with tarfile.open(archive) as tar:
        members = [m for m in tar.getmembers() if m.isfile()]
        tops = {PurePosixPath(m.name).parts[0] for m in members}
        strip = 1 if len(tops) == 1 else 0
        for member in members:
            path = _safe(member.name)
            if path is None or len(path.parts) <= strip or member.size > 2_000_000:
                continue
            parts = path.parts[strip:]
            if not (path.name.endswith(".py") or (len(parts) <= 2 and path.name.endswith(CONFIG_SUFFIXES))):
                continue
            out = target.joinpath(*parts)
            if len(str(out.resolve())) > 240:
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            stream = tar.extractfile(member)
            if stream is not None:
                out.write_bytes(stream.read())


def _store_wheel(wheel: dict, store: Path, read) -> str:
    """One file with the Python sources of a wheel, written once and shared by the scopes that install it.

    `read` gives the verified wheel file of a reference; it is only called for a wheel not stored yet.
    """
    name = wheel["sha256"][:32]
    if not Corpus.exists(store / name):
        store.mkdir(parents=True, exist_ok=True)
        sources, _ = _archive_sources(read(wheel).read_bytes(), wheel=True)
        Corpus.write(store / name, sources)
    return name


def _index_wheels(wheels: list[dict], store: Path, scope: Path, read) -> None:
    """Record the wheels of a scope: its `site/`. When two wheels ship one path, the first listed keeps it."""
    parts = [_store_wheel(wheel, store, read) for wheel in wheels]
    scope.parent.mkdir(parents=True, exist_ok=True)
    scope.with_name(scope.name + ".wheels.json").write_text(json.dumps(parts), encoding="utf-8")


def _seed(work: Workspace) -> dict:
    seed = {}
    for row in jsonl(work.path("raw/seed/cve-to-vf.jsonl")):
        seed.setdefault((row["advisory_id"], canonicalize_name(row["package_name"])), row)
    return seed


def packets(
    work: Workspace, queries: Path, out: Path, everything: bool = False, entrypoints: Path | None = None
) -> dict:
    """Case folders; `entrypoints` (from step04_entrypoints_preview) replaces each scope's
    entry points with those the next workspace will freeze."""
    rows = {row["query_id"]: row for row in jsonl(queries / "queries.jsonl")}
    scopes = {row["scope_id"]: row for row in jsonl(queries / "source_scopes.jsonl")}
    if entrypoints is not None:
        preview = {str(row["repo_id"]): row for row in jsonl(entrypoints)}
        repo_of = {row["scope_id"]: str(row["repo_id"]) for row in rows.values()}
        for scope_id, scope in scopes.items():
            new = preview[repo_of[scope_id]] if scope_id in repo_of else None
            if new:
                scope["root_files"] = new["root_files"]
                scope["package_roots"] = new["package_roots"]
        for row in rows.values():
            row["entry_points"] = preview[str(row["repo_id"])]["entry_points"]
    if everything:
        chosen = [row for row in rows.values() if row["status"] == "READY_FOR_REVIEW"]
        strata = {}
    else:
        sample = list(jsonl(queries / "sample.jsonl"))
        chosen = [rows[item["query_id"]] for item in sample]
        strata = {item["query_id"]: item["stratum"] for item in sample}
    seed = _seed(work)
    built = set()
    for query in chosen:
        scope = scopes[query["scope_id"]]
        folder = out / "scopes" / query["scope_id"][:16]
        if query["scope_id"] not in built and not folder.with_name(folder.name + ".wheels.json").exists():
            _extract_app(work.checked(scope["project_archive"]), folder / "app")
            _index_wheels(scope["wheels"], out / "store", folder, work.checked)
        built.add(query["scope_id"])
        advisory = seed.get((query["cve_id"], canonicalize_name(query["distribution"])), {})
        root_files = json.loads(scope["root_files"]) if isinstance(scope["root_files"], str) else scope["root_files"]
        package_roots = scope.get("package_roots") or {}
        if isinstance(package_roots, str):
            package_roots = json.loads(package_roots)
        record = {key: query[key] for key in (
            "query_id", "repo", "repo_id", "commit_sha", "scope_id", "cve_id", "distribution",
            "version", "artifact_sha256", "dependency_type",
        )} | {
            "stratum": strata.get(query["query_id"]),
            "scope_folder": f"scopes/{query['scope_id'][:16]}",
            "scope_packages": sorted(scope["package_wheels"]),
            "missing_packages": sorted(set(scope.get("missing_release_sources", [])) | {
                item["distribution"] for item in scope.get("missing", []) if item.get("distribution")
            }),
            "advisory": advisory.get("description", ""),
            "entry_points": [
                {"qualified_name": name, "files": (
                    [f"app/{file}" for file in root_files.get(name, [])]
                    or ([f"site/{package_roots[name]['file']}"] if name in package_roots else [])
                )}
                for name in query["entry_points"]
            ],
            "vfs": [
                {
                    "vf_id": anchor["vf_id"], "qualified_name": anchor["qualified_name"],
                    "file": f"site/{anchor['file']}", "start_line": anchor["start_line"],
                    "end_line": anchor["end_line"],
                }
                for anchor in query["vf_anchors"]
            ],
        }
        target = out / "queries" / query["query_id"][:16]
        target.mkdir(parents=True, exist_ok=True)
        (target / "query.json").write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"queries": len(chosen), "scopes": len(built), "folder": str(out)}


class Corpus:
    """The Python files of one folder in a single file, so that a word is searched without parsing."""

    @staticmethod
    def exists(folder: Path) -> bool:
        return folder.with_name(folder.name + ".corpus.json").exists()

    @staticmethod
    def write(folder: Path, sources: dict[str, bytes]) -> None:
        table, offset = [], 0
        with folder.with_name(folder.name + ".corpus").open("wb") as stream:
            for name, data in sorted(sources.items()):
                stream.write(data + b"\n")
                table.append([name, offset, len(data)])
                offset += len(data) + 1
        folder.with_name(folder.name + ".corpus.json").write_text(json.dumps(table), encoding="utf-8")

    def __init__(self, folder: Path, root: str, taken: set[str]):
        table = json.loads(folder.with_name(folder.name + ".corpus.json").read_text(encoding="utf-8"))
        self.starts = [offset for _, offset, _ in table]
        self.table = table
        self.names = []
        self.places = {}
        for name, offset, size in table:
            rel = f"{root}/{name}"
            kept = rel.casefold() not in taken
            self.names.append(rel if kept else None)
            if kept:
                self.places[rel] = (offset, size)
            taken.add(rel.casefold())
        with folder.with_name(folder.name + ".corpus").open("rb") as stream:
            empty = os.fstat(stream.fileno()).st_size == 0
            self.data = b"" if empty else mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)

    def search(self, pattern: re.Pattern):
        """Files, as scope paths, where the pattern matches."""
        position = 0
        while match := pattern.search(self.data, position):
            number = bisect_right(self.starts, match.start()) - 1
            name, offset, size = self.table[number]
            if self.names[number]:
                yield self.names[number], self.data[offset:offset + size]
            position = offset + size + 1


def _read_tree(folder: Path) -> dict[str, bytes]:
    """Python files of a folder. A file the system refuses to open (a scanner can block the copy of an
    exploit tool) is left out and named in `<folder>.unreadable.txt`."""
    sources, refused = {}, []
    for path in sorted(folder.rglob("*.py")) if folder.exists() else []:
        try:
            sources[path.relative_to(folder).as_posix()] = path.read_bytes()
        except OSError:
            refused.append(path.relative_to(folder).as_posix())
    if refused:
        folder.with_name(folder.name + ".unreadable.txt").write_text("\n".join(refused) + "\n", encoding="utf-8")
    return sources


class Index:
    """Functions and words of a scope folder (`app/` and `site/`), read on demand.

    Only files that contain the searched word are parsed, so one lookup in a whole
    environment takes seconds and little memory.
    """

    def __init__(self, scope: Path):
        self.scope = scope
        self._texts: dict[str, str] = {}
        self._spans: dict[str, list | None] = {}
        self._names: dict[str, dict[str, list]] = {}
        self._modules: dict[str, list] | None = None
        app = scope / "app"
        if not Corpus.exists(app):
            Corpus.write(app, _read_tree(app))
        taken: set[str] = set()
        self.parts = [Corpus(app, "app", taken)]
        listed = scope.with_name(scope.name + ".wheels.json")
        if listed.exists():
            store = scope.parent.parent / "store"
            self.parts += [Corpus(store / name, "site", taken) for name in json.loads(listed.read_text(encoding="utf-8"))]
        elif (scope / "site").exists():
            site = scope / "site"
            if not Corpus.exists(site):
                Corpus.write(site, _read_tree(site))
            self.parts.append(Corpus(site, "site", taken))

    def files_with(self, pattern: str) -> list[str]:
        found, compiled = [], re.compile(pattern.encode(), re.MULTILINE)
        for part in self.parts:
            for rel, data in part.search(compiled):
                self._texts.setdefault(rel, data.decode("utf-8", "replace").removeprefix("\ufeff"))
                found.append(rel)
        return found

    def lines(self, rel: str) -> list[str]:
        if rel not in self._texts:
            for part in self.parts:
                if rel in part.places:
                    offset, size = part.places[rel]
                    self._texts[rel] = part.data[offset:offset + size].decode("utf-8", "replace").removeprefix("\ufeff")
                    break
            else:
                raise FileNotFoundError(f"no such file in the scope: {rel}")
        return self._texts[rel].splitlines()

    def spans(self, rel: str) -> list | None:
        """(start, end, lexical name) of every function of a file; None when it does not parse."""
        if rel not in self._spans:
            self.lines(rel)
            self._names[rel] = {}
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse(self._texts[rel])
            except (SyntaxError, ValueError, RecursionError):
                self._spans[rel] = None
                return None
            parts = list(PurePosixPath(rel).with_suffix("").parts[1:])
            if parts and parts[-1] == "__init__":
                parts.pop()
            modules = [".".join(parts[index:]) for index in range(len(parts))] or [""]
            spans = self._spans[rel] = []
            self._walk(tree, [], rel, modules, spans)
        return self._spans[rel]

    def _walk(self, node, prefix, rel, modules, spans):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                lexical = prefix + [child.name]
                end = getattr(child, "end_lineno", child.lineno)
                start = min([child.lineno] + [d.lineno for d in getattr(child, "decorator_list", [])])
                if not isinstance(child, ast.ClassDef):
                    for module in modules:
                        name = ".".join(filter(None, [module, *lexical]))
                        self._names[rel].setdefault(name, []).append((rel, start, end))
                    spans.append((start, end, ".".join(filter(None, [modules[0], *lexical]))))
                self._walk(child, lexical, rel, modules, spans)
            else:
                self._walk(child, prefix, rel, modules, spans)

    def function(self, name: str) -> list[tuple[str, int, int]]:
        """(file, start, end) of every function with this qualified name."""
        if self._modules is None:
            self._modules = {}
            for part in self.parts:
                for rel in part.places:
                    steps = PurePosixPath(rel).with_suffix("").parts[1:]
                    steps = steps[:-1] if steps and steps[-1] == "__init__" else steps
                    self._modules.setdefault(steps[-1] if steps else "", []).append((rel, steps))
        wanted, found, seen = tuple(name.split(".")), [], set()
        for cut in range(len(wanted)):  # a file counts when a tail of its module path starts the name
            for rel, steps in self._modules.get(wanted[cut - 1] if cut else "", []):
                if rel not in seen and steps[len(steps) - cut:] == wanted[:cut] and self.spans(rel) is not None:
                    seen.add(rel)
                    found += self._names[rel].get(name, [])
        return found

    def enclosing(self, rel: str, line: int) -> str:
        spans = self.spans(rel)
        if spans is None:
            return "<file does not parse>"
        best = None
        for start, end, name in spans:
            if start <= line <= end and (best is None or start >= best[0]):
                best = (start, name)
        return best[1] if best else "<module>"


def _name_lines(text: str, word: str) -> set[int]:
    """Lines where `word` occurs as a code identifier (not in comments or strings)."""
    lines = set()
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.NAME and token.string == word:
                lines.add(token.start[0])
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return lines


def refs(query_dir: Path, name: str, within: str = "") -> dict:
    """Code lines naming the last part of NAME, and imports of its module.

    Matches identifiers only (comments and strings are skipped), so a hit can still be a
    same-named function or method of another class: read the receiver. `within` keeps the
    files whose scope path starts with it (`app/`, `site/starlette/`). `packages` counts
    the hits per top folder, also beyond the 400 listed.
    """
    record = json.loads((query_dir / "query.json").read_text(encoding="utf-8"))
    index = Index(query_dir.parent.parent / record["scope_folder"])
    short = name.rsplit(".", 1)[-1]
    module = name.rsplit(".", 1)[0] if "." in name else None
    hits, packages = [], Counter()
    for rel in index.files_with(rf"\b{re.escape(short)}\b"):
        if not rel.startswith(within):
            continue
        lines = index.lines(rel)
        for number in sorted(_name_lines("\n".join(lines) + "\n", short)):
            text = lines[number - 1]
            stripped = text.lstrip()
            if stripped.startswith(("def ", "async def ", "class ")) and f" {short}" in stripped.split("(")[0]:
                continue
            is_import = stripped.startswith(("import ", "from "))
            if is_import and module and module.split(".")[0] not in text:
                continue
            packages["/".join(rel.split("/")[:2])] += 1
            if len(hits) < 400:
                hits.append({
                    "file": rel, "line": number, "in": index.enclosing(rel, number),
                    "kind": "import" if is_import else "use", "text": stripped[:200],
                })
    total = sum(packages.values())
    return {"name": name, "hits": total, "packages": dict(packages.most_common()), "references": hits, "truncated": total > 400}


def grep(query_dir: Path, pattern: str, within: str = "", limit: int = 200) -> str:
    """Lines of the scope that match a regular expression, as `file:line: text`."""
    record = json.loads((query_dir / "query.json").read_text(encoding="utf-8"))
    index = Index(query_dir.parent.parent / record["scope_folder"])
    out, packages, compiled = [], Counter(), re.compile(pattern)
    for rel in index.files_with(pattern):
        if not rel.startswith(within):
            continue
        for number, line in enumerate(index.lines(rel), start=1):
            if compiled.search(line):
                packages["/".join(rel.split("/")[:2])] += 1
                if len(out) < limit:
                    out.append(f"{rel}:{number}: {line.strip()[:200]}")
    total = sum(packages.values())
    tail = f", first {limit} shown; per folder: {dict(packages.most_common())}" if total > limit else ""
    return "\n".join([*out, f"{total} lines{tail}"])


def show(query_dir: Path, place: str) -> str:
    """Source lines of one scope file: `site/pkg/mod.py:10-80`, or the files below `site/pkg/`."""
    record = json.loads((query_dir / "query.json").read_text(encoding="utf-8"))
    index = Index(query_dir.parent.parent / record["scope_folder"])
    rel, _, span = place.partition(":")
    if not rel.endswith(".py"):
        names = sorted(name for part in index.parts for name in part.places if name.startswith(rel))
        return "\n".join(names[:1000] + [f"{len(names)} files"])
    lines = index.lines(rel)
    first, _, last = span.partition("-")
    start = int(first or 1)
    end = min(int(last) if last else (start + 60 if first else len(lines)), len(lines), start + 1500)
    return "\n".join(f"{number}\t{lines[number - 1]}" for number in range(start, end + 1))


def check_path(query_dir: Path, proposal: dict, index: Index | None = None) -> dict:
    record = json.loads((query_dir / "query.json").read_text(encoding="utf-8"))
    vf_ids = {vf["vf_id"] for vf in record["vfs"]}
    decision = proposal.get("decision")
    id_errors = [] if proposal.get("query_id") == record["query_id"] else ["query_id must be the full id of query.json"]
    if decision != "REACHABLE":
        errors = id_errors
        if decision not in DECISIONS:
            errors.append(f"unknown decision {decision!r}")
        if proposal.get("path") or proposal.get("edges"):
            errors.append("only REACHABLE carries a path")
        if not proposal.get("reason"):
            errors.append("reason is required")
        if decision == "UNREACHABLE_IN_SCOPE":
            if proposal.get("frontier_complete") is not True:
                errors.append("UNREACHABLE_IN_SCOPE needs frontier_complete: true")
            if set(proposal.get("covered_vf_ids") or []) != vf_ids:
                errors.append("covered_vf_ids must list every vf_id")
            if not proposal.get("frontier"):
                errors.append("frontier must list the chains followed")
        return {"ok": not errors, "errors": errors, "implicit": []}
    index = index or Index(query_dir.parent.parent / record["scope_folder"])
    path = proposal.get("path") or []
    edges = proposal.get("edges") or []
    errors, notes = id_errors, []
    roots = {entry["qualified_name"] for entry in record["entry_points"]}
    vfs = {vf["vf_id"]: vf["qualified_name"] for vf in record["vfs"]}
    if not path or path[0] not in roots:
        errors.append("path does not start at a frozen entry point")
    if not path or vfs.get(proposal.get("target_vf_id")) != path[-1]:
        errors.append("path does not end at target_vf_id")
    defined = {name: index.function(name) for name in path}
    for name in path:
        if not defined[name]:
            errors.append(f"unknown function {name}")
    if len(edges) != max(len(path) - 1, 0):
        errors.append("need one edge per hop")
    for number, (caller, callee) in enumerate(zip(path, path[1:])):
        if number >= len(edges):
            break
        edge = edges[number]
        if edge.get("kind") == "implicit":
            notes.append(f"implicit edge {caller} -> {callee}: {edge.get('why', '')}")
            continue
        rel, line = edge.get("file", ""), edge.get("line")
        spans = defined[caller]
        if not any(file == rel and start <= (line or 0) <= end for file, start, end in spans):
            errors.append(f"edge {number + 1}: line {rel}:{line} is not inside {caller}")
            continue
        lines = index.lines(rel)
        text = lines[line - 1]
        short = callee.rsplit(".", 1)[-1]
        owner = callee.rsplit(".", 2)[-2] if callee.count(".") >= 1 else ""
        if short not in text and not (short in DUNDER_VIA_CLASS and owner and owner in text):
            errors.append(f"edge {number + 1}: {rel}:{line} does not mention {short}")
    return {"ok": not errors, "errors": errors, "implicit": notes}


SHEET_FIELDS = (
    "query_id", *KEY_FIELDS, "repo", "distribution", "version", "stratum",
    "agent_decision", "target_vf_id", "path", "frontier_complete", "covered_vf_ids", "agent_reason",
    "outside_scope_note", "if_entry", "vf_concern",
    "check_errors", "implicit_edges", "decision", "reviewer", "review_note",
)


def sheet(out: Path, target: Path) -> dict:
    rows, reviews, problems = [], [], Counter()
    for folder in sorted((out / "queries").iterdir()):
        record = json.loads((folder / "query.json").read_text(encoding="utf-8"))
        decision_file = folder / "decision.json"
        if not decision_file.exists():
            problems["no decision"] += 1
            proposal = {"decision": ""}
        else:
            proposal = json.loads(decision_file.read_text(encoding="utf-8-sig"))
        decision = proposal.get("decision", "")
        errors, implicit = [], []
        if decision not in DECISIONS:
            errors.append(f"unknown decision {decision!r}")
        else:
            result = check_path(folder, proposal)
            errors, implicit = result["errors"], result["implicit"]
        settled = decision in DECISIONS and not errors
        rows.append({
            "query_id": record["query_id"], **{key: record[key] for key in KEY_FIELDS},
            "repo": record["repo"], "distribution": record["distribution"], "version": record["version"],
            "stratum": "/".join(record.get("stratum") or []),
            "agent_decision": decision, "target_vf_id": proposal.get("target_vf_id", ""),
            "path": " -> ".join(proposal.get("path") or []),
            "frontier_complete": proposal.get("frontier_complete", ""),
            "covered_vf_ids": " ".join(proposal.get("covered_vf_ids") or []),
            "agent_reason": proposal.get("reason", ""),
            "outside_scope_note": proposal.get("outside_scope_note", ""),
            "if_entry": json.dumps(proposal["if_entry"], ensure_ascii=False) if proposal.get("if_entry") else "",
            "vf_concern": proposal.get("vf_concern", ""),
            "check_errors": "; ".join(errors), "implicit_edges": "; ".join(implicit),
            "decision": decision if settled else "", "reviewer": "", "review_note": "",
        })
        if settled:
            review = {
                "query_id": record["query_id"], **{key: record[key] for key in KEY_FIELDS},
                "reviewer": "agent", "role": "reviewer", "decision": decision,
                "reason": proposal.get("reason", ""), "evidence": f"queries/{folder.name}/decision.json",
            }
            if decision == "REACHABLE":
                review |= {"path": proposal["path"], "target_vf_id": proposal["target_vf_id"], "edges": proposal.get("edges", [])}
            if decision == "UNREACHABLE_IN_SCOPE":
                review |= {"frontier_complete": True, "covered_vf_ids": proposal["covered_vf_ids"]}
            reviews.append(review)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=SHEET_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    (target.parent / "agent-reviews.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in reviews), encoding="utf-8"
    )
    return {
        "queries": len(rows),
        "agent_decisions": dict(Counter(row["agent_decision"] or "MISSING" for row in rows)),
        "check_errors": sum(bool(row["check_errors"]) for row in rows),
        "implicit_edges": sum(bool(row["implicit_edges"]) for row in rows),
        "problems": dict(problems), "sheet": str(target),
    }


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument("--queries", type=Path, help="Folder with queries.jsonl, source_scopes.jsonl, sample.jsonl")
    arg.add_argument("--out", type=Path, help="Folder for the case folders")
    arg.add_argument("--packets", action="store_true")
    arg.add_argument("--all", action="store_true", help="Every ready query instead of the sample")
    arg.add_argument("--entrypoints", type=Path, help="Entry points to use instead of the frozen ones")
    arg.add_argument("--refs", nargs=2, metavar=("QUERY_DIR", "NAME"))
    arg.add_argument("--in", dest="within", default="", metavar="PREFIX", help="With --refs and --grep: only files below this scope path")
    arg.add_argument("--grep", nargs=2, metavar=("QUERY_DIR", "REGEX"))
    arg.add_argument("--show", nargs=2, metavar=("QUERY_DIR", "FILE[:START-END]"))
    arg.add_argument("--check", nargs=2, metavar=("QUERY_DIR", "PROPOSAL_JSON"))
    arg.add_argument("--sheet", type=Path)
    args = arg.parse_args()
    if args.refs:
        print_result(refs(Path(args.refs[0]), args.refs[1], args.within))
    elif args.grep:
        print(grep(Path(args.grep[0]), args.grep[1], args.within))
    elif args.show:
        print(show(Path(args.show[0]), args.show[1]))
    elif args.check:
        proposal = json.loads(Path(args.check[1]).read_text(encoding="utf-8-sig"))
        print_result(check_path(Path(args.check[0]), proposal))
    elif args.sheet:
        print_result(sheet(args.out, args.sheet))
    elif args.packets:
        print_result(packets(
            Workspace(args.work, args.protocol), args.queries, args.out, args.all, args.entrypoints
        ))
    else:
        arg.error("choose --packets, --refs, --check or --sheet")


if __name__ == "__main__":
    main()
