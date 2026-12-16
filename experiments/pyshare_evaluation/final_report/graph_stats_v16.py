"""Size of the call graph of every v16 application in its whole installed environment.

For each of the 358 repositories it joins the stored graph of the application with the stored graphs of
all installed packages (the project file of the whole environment) and counts nodes and edges.
Writes data/graph_stats_v16.csv.
"""
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import csv
import gzip
import json
from pathlib import Path

HERE = Path(__file__).parent
REPO = HERE.resolve().parents[2]
STORE = REPO / "artifacts/pipeline_runs/pyshare-build/63fca8065776"
RUN = REPO / "artifacts/pipeline_runs/evaluation-v16-20261214"
DATASET = REPO / "artifacts/datasets/pyshare-reachability-v16"
OUT = HERE / "data/graph_stats_v16.csv"


def lines(path: Path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def size(key: str) -> tuple:
    """Nodes, edges, confirmed static edges and unresolved calls of one stored graph."""
    path = STORE / "graphs" / f"{key}.json.gz"
    if not path.is_file():
        return key, None
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        graph = json.load(stream)
    edges = graph.get("edges") or []
    return key, (len(graph.get("nodes") or []), len(edges),
                 sum(1 for edge in edges if len(edge) > 4 and edge[4] == "confirmed_static"),
                 len(graph.get("unresolved") or []))


def main() -> None:
    repositories = {row["scope_id"]: row for row in csv.DictReader((DATASET / "repositories.csv").open(encoding="utf-8"))}
    wanted = {row["scope_id"]: sorted({ref["sha256"] for ref in row["wheels"]})
              for row in lines(RUN / "inputs/source_scopes.jsonl") if row["scope_id"] in repositories}
    projects = {}
    for path in (STORE / "projects").glob("*.json.gz"):
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            row = json.load(stream)
        # A scope has a project file for the slice and one for the whole environment (some wheels merged
        # into an equal build); keep the one that covers the most wheels.
        scope = row.get("scope_id")
        if scope in wanted and len(row["wheels"]) > len(projects.get(scope, {}).get("wheels", ())):
            projects[scope] = row
    print("repositories", len(repositories), "whole-environment projects", len(projects))

    keys = {project["application"] for project in projects.values()}
    keys |= {key for project in projects.values() for key in project["packages"].values()}
    with ProcessPoolExecutor(6) as pool:
        sizes = dict(pool.map(size, sorted(keys), chunksize=16))
    print("graphs", len(keys), "missing", sum(value is None for value in sizes.values()))

    queries = defaultdict(list)
    for row in csv.DictReader((DATASET / "queries.csv").open(encoding="utf-8")):
        queries[row["repo"]].append(row)
    rows = []
    for scope, repository in repositories.items():
        project = projects.get(scope)
        own = sizes.get(project["application"]) if project else None
        packages = [sizes.get(key) for key in project["packages"].values()] if project else []
        known = [value for value in packages if value]
        mine = queries[repository["repo"]]
        rows.append({
            "repo": repository["repo"], "frameworks": repository["frameworks"],
            "installed_packages": repository["installed_packages"], "python_bytes": repository["python_bytes"],
            "entry_points": len(project["entry_points"]) if project else "",
            "packages_with_graph": len(known), "packages_without_graph": len(packages) - len(known),
            "app_nodes": own[0] if own else "", "app_edges": own[1] if own else "",
            "nodes": (own[0] if own else 0) + sum(value[0] for value in known),
            "edges": (own[1] if own else 0) + sum(value[1] for value in known),
            "static_edges": (own[2] if own else 0) + sum(value[2] for value in known),
            "unresolved_calls": (own[3] if own else 0) + sum(value[3] for value in known),
            "queries": len(mine), "cves": len({row["cve_id"] for row in mine}),
            "vulnerable_packages": len({row["package"] for row in mine}),
            "reachable": sum(row["label"] == "REACHABLE" for row in mine),
            "has_project": bool(project),
        })
    with OUT.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print("wrote", OUT, Counter(row["has_project"] for row in rows))


if __name__ == "__main__":
    main()
