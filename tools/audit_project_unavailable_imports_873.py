"""Locate every unresolved import in the selected project source overlay."""

from __future__ import annotations

import ast
from collections import Counter
import hashlib
import json
from pathlib import Path


BASE = Path(__file__).resolve().parents[1]
GRAPH = BASE / "data/processed/reachability/project_graph_sources_873_v2"
CLOSURE = BASE / "data/processed/reachability/project_dependency_closure_873_v2"
OUTPUT = BASE / "data/processed/reachability/project_import_review_873_v1"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def import_root(node: ast.AST) -> str | None:
    if isinstance(node, ast.Import):
        return None
    if isinstance(node, ast.ImportFrom) and not node.level and node.module:
        return node.module.split(".", 1)[0]
    if isinstance(node, ast.Call):
        func = node.func
        dynamic = isinstance(func, ast.Name) and func.id == "__import__"
        dynamic |= isinstance(func, ast.Attribute) and func.attr == "import_module" \
            and isinstance(func.value, ast.Name) and func.value.id == "importlib"
        if dynamic and node.args and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, str):
            return node.args[0].value.split(".", 1)[0]
    return None


def occurrence_context(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> dict:
    scopes = []
    guarded_import_error = False
    conditional = False
    type_checking = False
    child = node
    ancestor = parents.get(node)
    while ancestor is not None:
        if isinstance(ancestor, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scopes.append(ancestor.name)
        elif isinstance(ancestor, ast.Try) and child in ancestor.body:
            guarded_import_error |= any(
                handler.type is None or any(isinstance(x, ast.Name) and x.id in
                                            {"ImportError", "ModuleNotFoundError"}
                                            for x in ast.walk(handler.type))
                for handler in ancestor.handlers)
        elif isinstance(ancestor, ast.If):
            conditional = True
            type_checking |= child in ancestor.body and any(
                isinstance(x, ast.Name) and x.id == "TYPE_CHECKING"
                for x in ast.walk(ancestor.test))
        child = ancestor
        ancestor = parents.get(ancestor)
    return {"scope": ".".join(reversed(scopes)) or "MODULE",
            "guarded_import_error": guarded_import_error,
            "conditional": conditional, "type_checking": type_checking}


def build_one(pid: str) -> dict:
    closure = json.loads((CLOSURE / f"{pid}.json").read_text(encoding="utf-8"))
    graph_path = GRAPH / pid / "manifest.json"
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    if closure["graph_source_manifest_sha256"] != sha(graph_path):
        raise ValueError(f"GRAPH_SOURCE_MANIFEST_DRIFT:{pid}")
    wanted = {row["import_root"] for row in closure["unavailable_imports"]}
    found: dict[str, list[dict]] = {name: [] for name in wanted}
    module_paths = [row["graph_path"] for row in graph["source_files"]]
    for row in graph["source_files"]:
        source = GRAPH / pid / "tree" / row["graph_path"]
        try:
            tree = ast.parse(source.read_bytes(), filename=row["graph_path"])
        except (SyntaxError, UnicodeError, ValueError):
            continue
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in ast.walk(tree):
            names = [alias.name.split(".", 1)[0] for alias in node.names] \
                if isinstance(node, ast.Import) else [import_root(node)]
            for name in names:
                if name not in wanted:
                    continue
                found[name].append({"graph_path": row["graph_path"],
                                    "source_path": row["source_path"],
                                    "source_sha256": row["original_sha256"],
                                    "line": node.lineno, "kind": type(node).__name__,
                                    **occurrence_context(node, parents)})
    records = []
    for name in sorted(wanted):
        occurrences = sorted(found[name], key=lambda x: (x["graph_path"], x["line"]))
        if not occurrences:
            raise ValueError(f"UNAVAILABLE_IMPORT_WITHOUT_SOURCE:{pid}:{name}")
        nested = [path for path in module_paths if path.endswith(f"/{name}.py")
                  or path.endswith(f"/{name}/__init__.py")]
        all_type = all(o["type_checking"] for o in occurrences)
        all_guarded = all(o["guarded_import_error"] or o["type_checking"] for o in occurrences)
        classification = ("TYPE_CHECKING_ONLY" if all_type else
                          "IMPORT_ERROR_GUARDED" if all_guarded else
                          "NESTED_LOCAL_NAME_COLLISION" if nested else
                          "UNAVAILABLE_RUNTIME_IMPORT")
        records.append({"import_root": name, "classification": classification,
                        "nested_local_candidates": sorted(nested),
                        "occurrences": occurrences,
                        "query_impact": "REQUIRES_FRONTIER_REVIEW"})
    return {"project_id": pid, "graph_source_manifest_sha256": sha(graph_path),
            "installed_manifest_sha256": closure["installed_manifest_sha256"],
            "imports": records}


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    counters = Counter()
    projects = []
    for path in sorted(CLOSURE.glob("*.json")):
        record = build_one(path.stem)
        (OUTPUT / path.name).write_text(json.dumps(record, sort_keys=True, indent=2) + "\n",
                                        encoding="utf-8")
        counters.update(x["classification"] for x in record["imports"])
        projects.append({"project_id": path.stem, "unavailable_imports": len(record["imports"])})
    report = ["# Unavailable import source audit", "",
              "Every import is located in the selected source overlay. Classification is based on static source context; query impact remains unresolved until call facts and path relevance are reviewed.",
              "", f"Projects: {len(projects)}; names: {sum(x['unavailable_imports'] for x in projects)}; "
              + ", ".join(f"{k}={v}" for k, v in sorted(counters.items())) + ".", "",
              "| Project | Unavailable import names |", "| --- | ---: |"]
    report += [f"| {row['project_id']} | {row['unavailable_imports']} |" for row in projects]
    report += ["", "Missing imports may affect later reachability: a witness can remain valid, but an absence proof needs query-relevant imported bodies or a certified frontier exclusion. No import is silently treated as unreachable.", ""]
    (OUTPUT / "REPORT.md").write_text("\n".join(report), encoding="utf-8")
    print(json.dumps({"projects": len(projects), "names": sum(x["unavailable_imports"] for x in projects),
                      "classification": dict(counters)}, sort_keys=True))


if __name__ == "__main__":
    main()
